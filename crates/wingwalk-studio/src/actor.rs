#![forbid(unsafe_code)]

//! Single-owner async [`StudioActor`], non-blocking [`StudioActorHandle`],
//! live [`wingwalk_council::DeliberationEngine`] integration (`--sim` / `--live`), and
//! [`StudioBridgeService`] implementing [`wingwalk_bridge::BridgeService`].

use crate::error::{Result, StudioError};
use crate::png_encode::{crop_frame_to_png, encode_frame_to_png, encode_rgba_to_png};
use crate::state::{ProjectProfile, StudioSnapshot, StudioTab};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};
use wingwalk_auth::{ActionIntent, GateApprovalReceipt};
use wingwalk_bridge::service::SurfaceFrameResponse;
use wingwalk_bridge::{
    BoxFuture, BridgeError, BridgeService, ChallengeWysiwysContext, MediaUploadResult,
    RequestContext,
};
use wingwalk_core::crypto::{random_hex, sha256_hex};
use wingwalk_core::{Clock, SessionClock};
use wingwalk_council::{
    CalloutSubjectInput, CliAdapter, CliDiscovery, CliModelBackend, DeliberationControl,
    DeliberationEngine, DeliberationOutput, Diagnosis, ExplainRequest, MockModelBackend, SeatSpec,
    find_executable,
};
use wingwalk_egui::{ExecutionMode, SafetyChromeState, WatchSensorState};
use wingwalk_media::FrameSlot;
use wingwalk_platform::{SupervisedChild, locate_wingwalk_helper, transcribe_via_helper};
use wingwalk_protocol::{
    ApprovalGateKind, ApprovalViewModel, AuthTier, CanonicalProblemId, DeliberationMode, RiskTier,
    RoutingMode, SelectionRegion, SurfaceKind, WatchEventKind,
};
use wingwalk_repair::{
    BackupManifest, FinalizeStagingInput, PatchDiffBundle, RepairPolicy, RepairState,
    RunGeneration, SessionSnapshot, StagingLease, UndoOutcome, WorkspaceActor,
};
use wingwalk_sandbox::{SandboxContext, ensure_private_dir, write_private_file};
use wingwalk_tokens::ThemeKind;
use wingwalk_transports::{
    DeviceSurface, HostKeyPolicy, NoopDeviceMediaAdapter, ReconnectPolicy, SshMuxConfig,
    SshMuxTransport, validate_device_http_url,
};
use wingwalk_watch::{
    HybridProblemCanonicalizer, ProblemInput, WatchCausalGraph, detect_causal_anomalies,
};

/// Council execution mode selected by `--sim` or `--live`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CouncilRunMode {
    #[default]
    Sim,
    Live,
}

impl CouncilRunMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sim => "sim",
            Self::Live => "live",
        }
    }
}

/// Live or simulated council engine executed asynchronously outside the [`StudioActor`] loop.
enum StudioCouncilEngine {
    Sim(DeliberationEngine<MockModelBackend>),
    Live(DeliberationEngine<CliModelBackend>),
}

impl StudioCouncilEngine {
    fn new(mode: CouncilRunMode, clock: Arc<dyn Clock>) -> (Self, CouncilRunMode) {
        if mode == CouncilRunMode::Live {
            let real_home = wingwalk_sandbox::home_dir();
            let discovery = CliDiscovery::detect(real_home.as_deref());
            let seats = default_live_seats(&discovery);
            if !seats.is_empty() {
                let sandbox_ctx = SandboxContext::new().with_real_home(real_home);
                let backend = Arc::new(CliModelBackend::new(discovery, seats, sandbox_ctx));
                let engine = DeliberationEngine::new(backend).with_clock(clock);
                return (Self::Live(engine), CouncilRunMode::Live);
            }
        }
        let backend = Arc::new(MockModelBackend::default());
        let engine = DeliberationEngine::new(backend).with_clock(clock);
        (Self::Sim(engine), CouncilRunMode::Sim)
    }

    async fn explain(
        &self,
        req: ExplainRequest,
        ctrl: DeliberationControl,
    ) -> wingwalk_council::Result<DeliberationOutput> {
        match self {
            Self::Sim(e) => e.explain(req, ctrl).await,
            Self::Live(e) => e.explain(req, ctrl).await,
        }
    }
}

fn default_live_seats(discovery: &CliDiscovery) -> Vec<SeatSpec> {
    let candidates = [
        ("claude", "anthropic", CliAdapter::Claude),
        ("codex", "openai", CliAdapter::Codex),
        ("gemini", "google", CliAdapter::Gemini),
        ("agy", "antigravity", CliAdapter::Agy),
    ];
    candidates
        .into_iter()
        .filter(|(_, _, adapter)| discovery.binary_for(adapter).is_some())
        .map(|(id, vendor, adapter)| SeatSpec {
            id: id.to_owned(),
            vendor: vendor.to_owned(),
            adapter,
            model: None,
            detected_model: None,
            effort: None,
            timeout_secs: 90,
            enabled: true,
        })
        .collect()
}

/// Stored binary media blob accepted via `/api/media/upload` or `/api/surface/capture-region`.
#[derive(Clone, Debug)]
pub struct StoredMediaItem {
    pub meta: MediaUploadResult,
    pub filename: Option<String>,
    pub bytes: Vec<u8>,
}

/// Active live surface metadata tracked by [`StudioActor`].
#[derive(Clone, Debug)]
struct ActiveSurfaceState {
    connected: bool,
    kind: String,
    surface_kind: SurfaceKind,
    label: String,
    target: Option<String>,
    warning: Option<String>,
}

impl Default for ActiveSurfaceState {
    fn default() -> Self {
        Self {
            connected: false,
            kind: "none".to_owned(),
            surface_kind: SurfaceKind::LocalDesktop,
            label: "Idle".to_owned(),
            target: None,
            warning: None,
        }
    }
}

/// Prepared voice transcription request extracted on-actor and executed off-actor in `spawn_blocking`.
enum PreparedTranscribeInput {
    MediaBytes {
        media_id: String,
        bytes: Vec<u8>,
        journal_dir: PathBuf,
        locale: String,
    },
    WavFile {
        path: PathBuf,
        locale: String,
    },
}

fn detect_installed_clis() -> Vec<String> {
    let real_home = wingwalk_sandbox::home_dir();
    ["claude", "codex", "gemini", "agy"]
        .into_iter()
        .filter(|name| find_executable(name, real_home.as_deref()).is_some())
        .map(str::to_owned)
        .collect()
}

/// Prepared deliberation context returned by `BeginExplain` so `DeliberationEngine::explain`
/// executes concurrently without blocking the single-owner [`StudioActor`] loop.
struct PreparedExplain {
    cid: CanonicalProblemId,
    generation: RunGeneration,
    cancel_rx: watch::Receiver<bool>,
    workspace_root: PathBuf,
    request: ExplainRequest,
}

/// Single-owner Studio state machine owning the active project's [`WorkspaceActor`],
/// live [`WatchCausalGraph`], zero-copy [`FrameSlot`], out-of-process [`SupervisedChild`]
/// helper browser, and optional [`SshMuxTransport`].
pub struct StudioActor {
    profile: ProjectProfile,
    workspace: WorkspaceActor,
    canonicalizer: HybridProblemCanonicalizer,
    clock: Arc<dyn Clock>,
    council_mode: CouncilRunMode,
    active_tab: StudioTab,
    theme: ThemeKind,
    safety: SafetyChromeState,
    watch_sensors: WatchSensorState,
    watch_graph: Option<WatchCausalGraph>,
    last_watch_anomalies: Vec<Value>,
    frame_slot: Arc<FrameSlot>,
    encoded_frame: Arc<Mutex<Option<SurfaceFrameResponse>>>,
    active_surface: ActiveSurfaceState,
    helper_browser: Option<SupervisedChild>,
    ssh_transport: Option<SshMuxTransport>,
    device_surface: Option<DeviceSurface>,
    detected_clis: Vec<String>,
    media_store: BTreeMap<String, StoredMediaItem>,
    session_captures: BTreeMap<String, Value>,
    diagnoses: BTreeMap<String, Diagnosis>,
    deleted_sessions: BTreeMap<String, bool>,
    profile_switch_count: u64,
}

impl StudioActor {
    /// Initializes a [`StudioActor`] in [`CouncilRunMode::Sim`] for `initial_profile`.
    pub fn new(initial_profile: ProjectProfile, clock: Arc<dyn Clock>) -> Result<Self> {
        Self::with_council_mode(initial_profile, clock, CouncilRunMode::Sim)
    }

    /// Initializes a [`StudioActor`] with an explicit [`CouncilRunMode`].
    pub fn with_council_mode(
        initial_profile: ProjectProfile,
        clock: Arc<dyn Clock>,
        council_mode: CouncilRunMode,
    ) -> Result<Self> {
        let policy = repair_policy_from_profile(&initial_profile);
        let workspace = WorkspaceActor::new(policy, &initial_profile.journal_dir, clock.clone())?;
        let mut safety = initial_profile.safety_chrome();
        if council_mode == CouncilRunMode::Sim {
            safety.execution_mode = ExecutionMode::Sim;
        }
        let ssh_transport = build_ssh_transport_for_profile(&initial_profile);
        let frame_slot = Arc::new(FrameSlot::new(format!("studio:{}", initial_profile.id)));
        let detected_clis = detect_installed_clis();

        Ok(Self {
            profile: initial_profile,
            workspace,
            canonicalizer: HybridProblemCanonicalizer::new(),
            clock,
            council_mode,
            active_tab: StudioTab::Cockpit,
            theme: ThemeKind::Dark,
            safety,
            watch_sensors: WatchSensorState::default(),
            watch_graph: None,
            last_watch_anomalies: Vec::new(),
            frame_slot,
            encoded_frame: Arc::new(Mutex::new(None)),
            active_surface: ActiveSurfaceState::default(),
            helper_browser: None,
            ssh_transport,
            device_surface: None,
            detected_clis,
            media_store: BTreeMap::new(),
            session_captures: BTreeMap::new(),
            diagnoses: BTreeMap::new(),
            deleted_sessions: BTreeMap::new(),
            profile_switch_count: 0,
        })
    }

    /// Returns a lock-free immutable [`StudioSnapshot`] for UI rendering.
    #[must_use]
    pub fn snapshot(&self) -> StudioSnapshot {
        StudioSnapshot {
            active_profile_id: self.profile.id.clone(),
            active_profile_name: self.profile.name.clone(),
            active_tab: self.active_tab,
            theme: self.theme,
            safety: self.safety.clone(),
            watch_sensors: self.watch_sensors.clone(),
            frame_telemetry: self.frame_slot.telemetry(),
            sessions: self.workspace.all_sessions(),
            repo_identity: self.workspace.repo_identity().clone(),
            helper_browser_running: self.helper_browser.is_some(),
            profile_switch_count: self.profile_switch_count,
        }
    }

    #[must_use]
    pub fn frame_slot(&self) -> Arc<FrameSlot> {
        Arc::clone(&self.frame_slot)
    }

    #[must_use]
    pub fn ssh_transport(&self) -> Option<&SshMuxTransport> {
        self.ssh_transport.as_ref()
    }

    /// Stops all live sensors (mic, Watch Me causal graph) and reaps any out-of-process helper
    /// browser child or active surface so NO capture stream can ever leak across project profiles.
    pub fn stop_all_sensors(&mut self) {
        if let Some(mut graph) = self.watch_graph.take() {
            graph.finalize();
        }
        self.watch_sensors = WatchSensorState::default();
        self.disconnect_surface_internal();
    }

    fn disconnect_surface_internal(&mut self) {
        self.helper_browser = None;
        self.device_surface = None;
        self.frame_slot.set_status(false, None);
        *self.encoded_frame.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.active_surface = ActiveSurfaceState::default();
        let mut next_safety = self.profile.safety_chrome();
        if self.council_mode == CouncilRunMode::Sim {
            next_safety.execution_mode = ExecutionMode::Sim;
        }
        self.safety = next_safety;
        self.ssh_transport = build_ssh_transport_for_profile(&self.profile);
    }

    fn active_surface_json(&self) -> Value {
        let mut telemetry = self.frame_slot.telemetry();
        if let Some(ref dev) = self.device_surface {
            let dev_stats = dev.stats();
            if dev_stats.seq > telemetry.seq {
                telemetry = dev_stats;
            }
        }
        if let Some(ref enc) = *self.encoded_frame.lock().unwrap_or_else(|e| e.into_inner())
            && enc.seq > telemetry.seq
        {
            telemetry.seq = enc.seq;
            telemetry.width = enc.width;
            telemetry.height = enc.height;
            telemetry.connected = true;
        }
        json!({
            "connected": self.active_surface.connected,
            "kind": self.active_surface.kind,
            "surfaceKind": self.active_surface.surface_kind.as_str(),
            "label": self.active_surface.label,
            "target": self.active_surface.target,
            "helperRunning": self.helper_browser.is_some(),
            "warning": self.active_surface.warning,
            "frameTelemetry": {
                "connected": telemetry.connected || self.active_surface.connected,
                "seq": telemetry.seq,
                "framesReceived": telemetry.frames_received,
                "framesDropped": telemetry.frames_dropped,
                "width": telemetry.width,
                "height": telemetry.height,
                "fpsX10": telemetry.fps_x10,
            },
        })
    }

    /// Switches the active project profile cleanly:
    /// 1. Stops live mic, Watch Me, and out-of-process helper browser immediately.
    /// 2. Rebuilds [`WorkspaceActor`] and [`SafetyChromeState`] for the new profile.
    pub fn switch_profile(&mut self, next: ProjectProfile) -> Result<StudioSnapshot> {
        self.stop_all_sensors();

        let policy = repair_policy_from_profile(&next);
        let next_workspace = WorkspaceActor::new(policy, &next.journal_dir, self.clock.clone())?;
        let mut next_safety = next.safety_chrome();
        if self.council_mode == CouncilRunMode::Sim {
            next_safety.execution_mode = ExecutionMode::Sim;
        }
        let next_ssh = build_ssh_transport_for_profile(&next);

        self.profile = next;
        self.workspace = next_workspace;
        self.safety = next_safety;
        self.ssh_transport = next_ssh;
        self.media_store.clear();
        self.diagnoses.clear();
        self.deleted_sessions.clear();
        self.last_watch_anomalies.clear();
        self.profile_switch_count = self.profile_switch_count.saturating_add(1);
        Ok(self.snapshot())
    }

    /// Starts a live Watch Me causal session (and optionally enables microphone capture).
    pub fn start_watch(&mut self, enable_mic: bool) -> Result<String> {
        let session_id = format!("watch-{}-{}", self.clock.now_ms(), random_hex(4));
        let sc = SessionClock::start(self.clock.clone());
        let graph = WatchCausalGraph::new(
            &session_id,
            self.safety.surface_kind,
            &self.profile.name,
            sc,
        )?;
        self.watch_graph = Some(graph);
        self.last_watch_anomalies.clear();
        self.watch_sensors.watch_live = true;
        self.watch_sensors.mic_live = enable_mic;
        self.watch_sensors.mic_muted = false;
        self.watch_sensors.elapsed_secs = 0;
        self.watch_sensors.frames_captured = 0;
        Ok(session_id)
    }

    /// Records a [`WatchEventKind`] into the active [`WatchCausalGraph`].
    pub fn record_watch_event(&mut self, kind: WatchEventKind) -> Option<u64> {
        let graph = self.watch_graph.as_mut()?;
        let seq = graph.record_now(kind);
        self.watch_sensors.frames_captured = self.watch_sensors.frames_captured.saturating_add(1);
        Some(seq)
    }

    /// Toggles microphone live/mute flags safely.
    pub fn set_mic_state(&mut self, live: bool, muted: bool) {
        self.watch_sensors.mic_live = live;
        self.watch_sensors.mic_muted = if live { muted } else { false };
    }

    /// Launches an out-of-process `wingwalk-helper browser` child supervised by [`SupervisedChild`]
    /// so untrusted target web sites never load inside the privileged Studio shell.
    pub fn spawn_helper_browser(&mut self, command: Command) -> Result<()> {
        self.helper_browser = None;
        let child = SupervisedChild::spawn(command)?;
        self.helper_browser = Some(child);
        Ok(())
    }

    pub fn set_tab(&mut self, tab: StudioTab) {
        self.active_tab = tab;
    }

    pub fn set_theme(&mut self, theme: ThemeKind) {
        self.theme = theme;
    }

    pub fn workspace_mut(&mut self) -> &mut WorkspaceActor {
        &mut self.workspace
    }

    fn canonicalize_explain_body(&self, body: &Value) -> Result<CanonicalProblemId> {
        if let Some(raw_id) = body
            .get("canonicalId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Ok(CanonicalProblemId::parse(raw_id)?);
        }
        let title = body
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("Studio Problem");
        let prompt = body
            .get("userPrompt")
            .or_else(|| body.get("description"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let input = ProblemInput {
            surface: self.safety.surface_kind,
            element_id: body
                .get("elementId")
                .and_then(Value::as_str)
                .unwrap_or("studio:panel")
                .to_owned(),
            title: title.to_owned(),
            category: body
                .get("category")
                .and_then(Value::as_str)
                .unwrap_or("Studio")
                .to_owned(),
            current_value: String::new(),
            ui_hint: prompt.to_owned(),
            route_or_url: body
                .get("route")
                .or_else(|| body.get("targetUrl"))
                .and_then(Value::as_str)
                .map(str::to_owned),
            target_selector: body
                .get("selector")
                .and_then(Value::as_str)
                .map(str::to_owned),
            error_signature: body
                .get("errorSignature")
                .and_then(Value::as_str)
                .map(str::to_owned),
            stack_top_frame: None,
            anomaly_kinds: Vec::new(),
            region: None,
            is_warning_or_error: true,
        };
        Ok(self.canonicalizer.canonicalize(&input, &[]).canonical_id)
    }

    fn studio_state_json(&self, mutations_enabled: bool) -> Value {
        let snap = self.snapshot();
        let policy = self.workspace.policy();
        json!({
            "activeProfileId": snap.active_profile_id,
            "activeProfileName": snap.active_profile_name,
            "workspaceRoot": self.profile.workspace_root.display().to_string(),
            "configPath": self.profile.config_path.as_ref().map(|p| p.display().to_string()),
            "activeTab": snap.active_tab,
            "theme": format!("{:?}", snap.theme).to_ascii_lowercase(),
            "mode": self.council_mode.as_str(),
            "safety": {
                "targetLabel": snap.safety.target_label,
                "surfaceKind": snap.safety.surface_kind.as_str(),
                "executionMode": snap.safety.execution_mode.badge_label(),
                "remoteHost": snap.safety.remote_host,
            },
            "watchSensors": {
                "micLive": snap.watch_sensors.mic_live,
                "micMuted": snap.watch_sensors.mic_muted,
                "watchLive": snap.watch_sensors.watch_live,
                "elapsedSecs": snap.watch_sensors.elapsed_secs,
                "framesCaptured": snap.watch_sensors.frames_captured,
            },
            "watchAnomalies": self.last_watch_anomalies,
            "guardrails": {
                "autoTestInWorktree": policy.auto_test_in_worktree,
                "isolatedWorktree": policy.isolated_worktree,
                "requireDiffApproval": policy.require_diff_approval,
                "requireSignedHead": policy.require_signed_head,
                "allowedExtensions": policy.allowed_extensions,
                "mutationsEnabled": mutations_enabled,
            },
            "repoIdentity": snap.repo_identity,
            "sessionsCount": snap.sessions.len(),
            "profileSwitchCount": snap.profile_switch_count,
            "helperBrowserRunning": snap.helper_browser_running,
            "detectedClis": self.detected_clis,
            "activeSurface": self.active_surface_json(),
        })
    }
}

fn repair_policy_from_profile(profile: &ProjectProfile) -> RepairPolicy {
    let mut policy = RepairPolicy::new(&profile.workspace_root);
    if !profile.config.repair.allowed_extensions.is_empty() {
        policy.allowed_extensions = profile.config.repair.allowed_extensions.clone();
    }
    policy.isolated_worktree = profile.config.repair.isolated_worktree;
    policy.auto_test_in_worktree = profile.config.repair.auto_test_in_worktree;
    policy.require_diff_approval = profile.config.repair.require_diff_approval;
    policy.require_signed_head = profile.config.repair.require_signed_head;
    policy.verify_cmd = profile.config.repair.verify_cmd.clone();
    policy.build_cmd = profile.config.repair.build_cmd.clone();
    policy.deploy_cmd = profile.config.repair.deploy_cmd.clone();
    policy
}

fn build_ssh_transport_for_profile(profile: &ProjectProfile) -> Option<SshMuxTransport> {
    let ssh_cfg = profile.config.sites.iter().find_map(|s| s.ssh.as_ref())?;
    SshMuxTransport::new(SshMuxConfig {
        host: ssh_cfg.host.clone(),
        user: ssh_cfg.user.clone(),
        port: ssh_cfg.port,
        identity_file: ssh_cfg.identity_file.as_ref().map(PathBuf::from),
        control_dir: profile.journal_dir.join("ssh-mux"),
        control_persist_secs: 60,
        host_key_policy: HostKeyPolicy::StrictKnownHosts,
        reconnect: ReconnectPolicy::default(),
    })
    .ok()
}

enum StudioCmd {
    SwitchProfile {
        profile: Box<ProjectProfile>,
        reply: oneshot::Sender<Result<StudioSnapshot>>,
    },
    SetTab {
        tab: StudioTab,
        reply: oneshot::Sender<StudioSnapshot>,
    },
    SetTheme {
        theme: ThemeKind,
        reply: oneshot::Sender<StudioSnapshot>,
    },
    StartWatch {
        enable_mic: bool,
        reply: oneshot::Sender<Result<String>>,
    },
    StopAllSensors {
        reply: oneshot::Sender<StudioSnapshot>,
    },
    SetMicState {
        live: bool,
        muted: bool,
        reply: oneshot::Sender<StudioSnapshot>,
    },
    RecordWatchEvent {
        kind: WatchEventKind,
        reply: oneshot::Sender<Option<u64>>,
    },
    SpawnHelperBrowser {
        command: Command,
        reply: oneshot::Sender<Result<()>>,
    },
    PrepareStaging {
        session_id: CanonicalProblemId,
        reply: oneshot::Sender<Result<StagingLease>>,
    },
    FinalizeStaging {
        session_id: CanonicalProblemId,
        generation: RunGeneration,
        input: FinalizeStagingInput,
        reply: oneshot::Sender<Result<(ApprovalViewModel, PatchDiffBundle)>>,
    },
    // BridgeService RPCs
    BridgeHealth {
        ctx: RequestContext,
        reply: oneshot::Sender<Value>,
    },
    BridgeMetrics {
        reply: oneshot::Sender<Value>,
    },
    BridgeStudioState {
        mutations_enabled: bool,
        reply: oneshot::Sender<Value>,
    },
    BridgeSwitchProfile {
        body: Value,
        mutations_enabled: bool,
        reply: oneshot::Sender<std::result::Result<Value, BridgeError>>,
    },
    BridgeWatchStart {
        body: Value,
        reply: oneshot::Sender<std::result::Result<Value, BridgeError>>,
    },
    BridgeWatchEvent {
        body: Value,
        reply: oneshot::Sender<std::result::Result<Value, BridgeError>>,
    },
    BridgeWatchStop {
        reply: oneshot::Sender<Value>,
    },
    BridgeWatchPanicDiscard {
        reply: oneshot::Sender<Value>,
    },
    BridgeListSessions {
        reply: oneshot::Sender<Value>,
    },
    BridgeGetSession {
        canonical_id: String,
        reply: oneshot::Sender<Value>,
    },
    BridgeDeleteSession {
        canonical_id: String,
        reply: oneshot::Sender<Value>,
    },
    BridgeBeginExplain {
        body: Value,
        reply: oneshot::Sender<std::result::Result<PreparedExplain, BridgeError>>,
    },
    BridgeFinishExplain {
        cid: CanonicalProblemId,
        generation: RunGeneration,
        diagnosis: Box<Diagnosis>,
        trace_id: String,
        reply: oneshot::Sender<Value>,
    },
    BridgeFailExplain {
        cid: CanonicalProblemId,
        generation: RunGeneration,
        error: String,
        reply: oneshot::Sender<()>,
    },
    BridgeStageRepair {
        body: Value,
        reply: oneshot::Sender<std::result::Result<Value, BridgeError>>,
    },
    BridgeApproveRepair {
        body: Value,
        gate_receipt: Option<GateApprovalReceipt>,
        reply: oneshot::Sender<std::result::Result<Value, BridgeError>>,
    },
    BridgeRejectRepair {
        body: Value,
        reply: oneshot::Sender<std::result::Result<Value, BridgeError>>,
    },
    BridgeRevertRepair {
        body: Value,
        gate_receipt: Option<GateApprovalReceipt>,
        reply: oneshot::Sender<std::result::Result<Value, BridgeError>>,
    },
    BridgeDeploy {
        body: Value,
        gate_receipt: Option<GateApprovalReceipt>,
        reply: oneshot::Sender<std::result::Result<Value, BridgeError>>,
    },
    BridgeStoreMedia {
        mime_type: String,
        filename: Option<String>,
        bytes: Vec<u8>,
        reply: oneshot::Sender<MediaUploadResult>,
    },
    BridgeChallengeContext {
        intent: ActionIntent,
        canonical_id: Option<String>,
        reply: oneshot::Sender<ChallengeWysiwysContext>,
    },
    BridgeConnectSurface {
        body: Value,
        reply: oneshot::Sender<std::result::Result<Value, BridgeError>>,
    },
    BridgeDisconnectSurface {
        reply: oneshot::Sender<Value>,
    },
    BridgeCaptureRegion {
        body: Value,
        reply: oneshot::Sender<std::result::Result<Value, BridgeError>>,
    },
    BridgePrepareTranscribeVoice {
        body: Value,
        reply: oneshot::Sender<std::result::Result<PreparedTranscribeInput, BridgeError>>,
    },
}

/// Async message-passing handle to [`StudioActor`] spawned on an injected
/// `tokio::runtime::Handle` (zero `OwnedRuntime`, zero GUI-thread `block_on`).
#[derive(Clone)]
pub struct StudioActorHandle {
    tx: mpsc::Sender<StudioCmd>,
    snapshot_rx: watch::Receiver<StudioSnapshot>,
    frame_slot: Arc<FrameSlot>,
    encoded_frame: Arc<Mutex<Option<SurfaceFrameResponse>>>,
    council: Arc<StudioCouncilEngine>,
    effective_mode: CouncilRunMode,
}

impl StudioActorHandle {
    /// Spawns `actor` onto `handle` without touching or entering the caller's thread runtime.
    #[must_use]
    pub fn spawn(mut actor: StudioActor, handle: &tokio::runtime::Handle) -> Self {
        let (council_engine, effective_mode) =
            StudioCouncilEngine::new(actor.council_mode, actor.clock.clone());
        actor.council_mode = effective_mode;
        if effective_mode == CouncilRunMode::Sim {
            actor.safety.execution_mode = ExecutionMode::Sim;
        }
        let council = Arc::new(council_engine);

        let initial_snap = actor.snapshot();
        let frame_slot = actor.frame_slot();
        let encoded_frame = Arc::clone(&actor.encoded_frame);
        let (snapshot_tx, snapshot_rx) = watch::channel(initial_snap);
        let (tx, mut rx) = mpsc::channel::<StudioCmd>(256);

        handle.spawn(async move {
            while let Some(cmd) = rx.recv().await {
                match cmd {
                    StudioCmd::SwitchProfile { profile, reply } => {
                        let res = actor.switch_profile(*profile);
                        let _ = snapshot_tx.send(actor.snapshot());
                        let _ = reply.send(res);
                    }
                    StudioCmd::SetTab { tab, reply } => {
                        actor.set_tab(tab);
                        let snap = actor.snapshot();
                        let _ = snapshot_tx.send(snap.clone());
                        let _ = reply.send(snap);
                    }
                    StudioCmd::SetTheme { theme, reply } => {
                        actor.set_theme(theme);
                        let snap = actor.snapshot();
                        let _ = snapshot_tx.send(snap.clone());
                        let _ = reply.send(snap);
                    }
                    StudioCmd::StartWatch { enable_mic, reply } => {
                        let res = actor.start_watch(enable_mic);
                        let _ = snapshot_tx.send(actor.snapshot());
                        let _ = reply.send(res);
                    }
                    StudioCmd::StopAllSensors { reply } => {
                        actor.stop_all_sensors();
                        let snap = actor.snapshot();
                        let _ = snapshot_tx.send(snap.clone());
                        let _ = reply.send(snap);
                    }
                    StudioCmd::SetMicState { live, muted, reply } => {
                        actor.set_mic_state(live, muted);
                        let snap = actor.snapshot();
                        let _ = snapshot_tx.send(snap.clone());
                        let _ = reply.send(snap);
                    }
                    StudioCmd::RecordWatchEvent { kind, reply } => {
                        let seq = actor.record_watch_event(kind);
                        let _ = snapshot_tx.send(actor.snapshot());
                        let _ = reply.send(seq);
                    }
                    StudioCmd::SpawnHelperBrowser { command, reply } => {
                        let res = actor.spawn_helper_browser(command);
                        let _ = snapshot_tx.send(actor.snapshot());
                        let _ = reply.send(res);
                    }
                    StudioCmd::PrepareStaging { session_id, reply } => {
                        let res = actor
                            .workspace
                            .prepare_staging(&session_id)
                            .map(|(lease, _)| lease)
                            .map_err(StudioError::from);
                        let _ = snapshot_tx.send(actor.snapshot());
                        let _ = reply.send(res);
                    }
                    StudioCmd::FinalizeStaging {
                        session_id,
                        generation,
                        input,
                        reply,
                    } => {
                        let res = actor
                            .workspace
                            .finalize_staging(&session_id, generation, input)
                            .map_err(StudioError::from);
                        let _ = snapshot_tx.send(actor.snapshot());
                        let _ = reply.send(res);
                    }
                    StudioCmd::BridgeHealth { ctx, reply } => {
                        let snap = actor.snapshot();
                        let _ = reply.send(json!({
                            "ok": true,
                            "profile": snap.active_profile_name,
                            "site": ctx.site.unwrap_or_else(|| snap.active_profile_id.clone()),
                            "siteAllowed": true,
                            "mode": actor.council_mode.as_str(),
                            "mutationsEnabled": ctx.mutations_enabled,
                            "repo": snap.repo_identity,
                            "watchLive": snap.watch_sensors.watch_live,
                            "micLive": snap.watch_sensors.mic_live,
                        }));
                    }
                    StudioCmd::BridgeMetrics { reply } => {
                        let snap = actor.snapshot();
                        let _ = reply.send(json!({
                            "active_sessions": snap.sessions.len(),
                            "active_profile": snap.active_profile_name,
                            "workspace": actor.profile.workspace_root.display().to_string(),
                            "mode": actor.council_mode.as_str(),
                            "watch_live": snap.watch_sensors.watch_live,
                            "mic_live": snap.watch_sensors.mic_live,
                            "profile_switch_count": snap.profile_switch_count,
                            "frame_telemetry": {
                                "width": snap.frame_telemetry.width,
                                "height": snap.frame_telemetry.height,
                                "seq": snap.frame_telemetry.seq,
                                "frames_received": snap.frame_telemetry.frames_received,
                                "frames_dropped": snap.frame_telemetry.frames_dropped,
                            },
                        }));
                    }
                    StudioCmd::BridgeStudioState {
                        mutations_enabled,
                        reply,
                    } => {
                        let _ = reply.send(actor.studio_state_json(mutations_enabled));
                    }
                    StudioCmd::BridgeSwitchProfile {
                        body,
                        mutations_enabled,
                        reply,
                    } => {
                        let res =
                            handle_bridge_switch_profile(&mut actor, &body, mutations_enabled);
                        let _ = snapshot_tx.send(actor.snapshot());
                        let _ = reply.send(res);
                    }
                    StudioCmd::BridgeWatchStart { body, reply } => {
                        let enable_mic = body
                            .get("enableMic")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        let res = actor
                            .start_watch(enable_mic)
                            .map(|watch_id| {
                                json!({
                                    "watchId": watch_id,
                                    "watchLive": actor.watch_sensors.watch_live,
                                    "micLive": actor.watch_sensors.mic_live,
                                })
                            })
                            .map_err(|e| BridgeError::Internal(e.to_string()));
                        let _ = snapshot_tx.send(actor.snapshot());
                        let _ = reply.send(res);
                    }
                    StudioCmd::BridgeWatchEvent { body, reply } => {
                        let res = handle_bridge_watch_event(&mut actor, &body);
                        let _ = snapshot_tx.send(actor.snapshot());
                        let _ = reply.send(res);
                    }
                    StudioCmd::BridgeWatchStop { reply } => {
                        let val = handle_bridge_watch_stop(&mut actor);
                        let _ = snapshot_tx.send(actor.snapshot());
                        let _ = reply.send(val);
                    }
                    StudioCmd::BridgeWatchPanicDiscard { reply } => {
                        actor.stop_all_sensors();
                        actor.last_watch_anomalies.clear();
                        let _ = snapshot_tx.send(actor.snapshot());
                        let _ = reply.send(json!({
                            "discarded": true,
                            "watchLive": false,
                            "micLive": false,
                        }));
                    }
                    StudioCmd::BridgeListSessions { reply } => {
                        let sessions: Vec<Value> = actor
                            .workspace
                            .all_sessions()
                            .into_iter()
                            .filter(|s| !actor.deleted_sessions.contains_key(s.session_id.as_str()))
                            .filter_map(|s| {
                                let mut v = serde_json::to_value(&s).ok()?;
                                if let Some(diag) = actor.diagnoses.get(s.session_id.as_str())
                                    && let Some(obj) = v.as_object_mut()
                                {
                                    obj.insert("diagnosis".into(), json!(diag));
                                }
                                Some(v)
                            })
                            .collect();
                        let _ = reply.send(json!({ "sessions": sessions }));
                    }
                    StudioCmd::BridgeGetSession {
                        canonical_id,
                        reply,
                    } => {
                        let snap = CanonicalProblemId::parse(&canonical_id)
                            .ok()
                            .and_then(|cid| actor.workspace.session_snapshot(&cid));
                        let diag = actor.diagnoses.get(&canonical_id).cloned();
                        let _ = reply.send(json!({
                            "canonicalId": canonical_id,
                            "session": snap,
                            "diagnosis": diag,
                        }));
                    }
                    StudioCmd::BridgeDeleteSession {
                        canonical_id,
                        reply,
                    } => {
                        actor.deleted_sessions.insert(canonical_id.clone(), true);
                        actor.diagnoses.remove(&canonical_id);
                        let _ = reply.send(json!({
                            "deleted": true,
                            "canonicalId": canonical_id,
                        }));
                    }
                    StudioCmd::BridgeBeginExplain { body, reply } => {
                        let res = prepare_bridge_explain(&mut actor, &body);
                        let _ = snapshot_tx.send(actor.snapshot());
                        let _ = reply.send(res);
                    }
                    StudioCmd::BridgeFinishExplain {
                        cid,
                        generation,
                        diagnosis,
                        trace_id,
                        reply,
                    } => {
                        let questions: Vec<String> =
                            if !diagnosis.question_for_user.trim().is_empty() {
                                vec![diagnosis.question_for_user.clone()]
                            } else {
                                Vec::new()
                            };
                        let _ = actor.workspace.complete_explain(
                            &cid,
                            generation,
                            diagnosis.headline.clone(),
                            diagnosis.what_happened.clone(),
                            diagnosis.murderboard_blocked,
                            diagnosis.murderboard_objections.clone(),
                        );
                        actor
                            .diagnoses
                            .insert(cid.as_str().to_owned(), (*diagnosis).clone());
                        let _ = snapshot_tx.send(actor.snapshot());
                        let _ = reply.send(json!({
                            "canonicalId": cid.as_str(),
                            "generation": generation.0,
                            "status": "diagnosed",
                            "mode": actor.council_mode.as_str(),
                            "traceId": trace_id,
                            "headline": diagnosis.headline,
                            "whatHappened": diagnosis.what_happened,
                            "canFix": diagnosis.can_fix,
                            "fixTitle": diagnosis.fix_title,
                            "fixPlan": diagnosis.fix_plan,
                            "seatNotes": diagnosis.seat_notes,
                            "murderboardBlocked": diagnosis.murderboard_blocked,
                            "murderboardObjections": diagnosis.murderboard_objections,
                            "questionsForUser": questions,
                            "modelsUsed": diagnosis.models_used,
                            "diagnosis": diagnosis,
                        }));
                    }
                    StudioCmd::BridgeFailExplain {
                        cid,
                        generation,
                        error,
                        reply,
                    } => {
                        let _ = actor.workspace.fail_explain(&cid, generation, error);
                        let _ = snapshot_tx.send(actor.snapshot());
                        let _ = reply.send(());
                    }
                    StudioCmd::BridgeStageRepair { body, reply } => {
                        let res = handle_bridge_stage_repair(&mut actor, &body);
                        let _ = snapshot_tx.send(actor.snapshot());
                        let _ = reply.send(res);
                    }
                    StudioCmd::BridgeApproveRepair {
                        body,
                        gate_receipt,
                        reply,
                    } => {
                        let res = handle_bridge_approve_repair(&mut actor, &body, gate_receipt);
                        let _ = snapshot_tx.send(actor.snapshot());
                        let _ = reply.send(res);
                    }
                    StudioCmd::BridgeRejectRepair { body, reply } => {
                        let res = handle_bridge_reject_repair(&mut actor, &body);
                        let _ = snapshot_tx.send(actor.snapshot());
                        let _ = reply.send(res);
                    }
                    StudioCmd::BridgeRevertRepair {
                        body,
                        gate_receipt,
                        reply,
                    } => {
                        let res = handle_bridge_revert_repair(&mut actor, &body, gate_receipt);
                        let _ = snapshot_tx.send(actor.snapshot());
                        let _ = reply.send(res);
                    }
                    StudioCmd::BridgeDeploy {
                        body,
                        gate_receipt,
                        reply,
                    } => {
                        let res = handle_bridge_deploy(&mut actor, &body, gate_receipt);
                        let _ = reply.send(res);
                    }
                    StudioCmd::BridgeStoreMedia {
                        mime_type,
                        filename,
                        bytes,
                        reply,
                    } => {
                        let id = format!("media-{}", random_hex(8));
                        let meta = MediaUploadResult {
                            media_ref_id: id.clone(),
                            sha256: sha256_hex(&bytes),
                            bytes: bytes.len(),
                            mime_type,
                        };
                        actor.media_store.insert(
                            id,
                            StoredMediaItem {
                                meta: meta.clone(),
                                filename,
                                bytes,
                            },
                        );
                        let _ = reply.send(meta);
                    }
                    StudioCmd::BridgeChallengeContext {
                        intent,
                        canonical_id,
                        reply,
                    } => {
                        let ctx = build_challenge_context(&actor, intent, canonical_id);
                        let _ = reply.send(ctx);
                    }
                    StudioCmd::BridgeConnectSurface { body, reply } => {
                        let res = handle_bridge_connect_surface(&mut actor, &body);
                        let _ = snapshot_tx.send(actor.snapshot());
                        let _ = reply.send(res);
                    }
                    StudioCmd::BridgeDisconnectSurface { reply } => {
                        actor.disconnect_surface_internal();
                        let val = actor.active_surface_json();
                        let _ = snapshot_tx.send(actor.snapshot());
                        let _ = reply.send(val);
                    }
                    StudioCmd::BridgeCaptureRegion { body, reply } => {
                        let res = handle_bridge_capture_region(&mut actor, &body);
                        let _ = reply.send(res);
                    }
                    StudioCmd::BridgePrepareTranscribeVoice { body, reply } => {
                        let res = prepare_bridge_transcribe_voice(&actor, &body);
                        let _ = reply.send(res);
                    }
                }
            }
        });

        Self {
            tx,
            snapshot_rx,
            frame_slot,
            encoded_frame,
            council,
            effective_mode,
        }
    }

    /// Returns the effective council mode (`Sim` or `Live`).
    #[must_use]
    pub const fn council_mode(&self) -> CouncilRunMode {
        self.effective_mode
    }

    /// Reads the latest [`StudioSnapshot`] in O(1) with ZERO blocking on the UI thread!
    #[must_use]
    pub fn snapshot_latest(&self) -> StudioSnapshot {
        self.snapshot_rx.borrow().clone()
    }

    /// Subscribes to live [`StudioSnapshot`] updates.
    #[must_use]
    pub fn subscribe_snapshots(&self) -> watch::Receiver<StudioSnapshot> {
        self.snapshot_rx.clone()
    }

    /// Direct handle to the zero-copy [`FrameSlot`] for native GPU / viewport rendering.
    #[must_use]
    pub fn frame_slot(&self) -> Arc<FrameSlot> {
        Arc::clone(&self.frame_slot)
    }

    /// Non-blocking UI command fire-and-forget for switching Studio tabs without calling `block_on`.
    pub fn try_set_tab(&self, tab: StudioTab) -> bool {
        let (reply, _rx) = oneshot::channel();
        self.tx.try_send(StudioCmd::SetTab { tab, reply }).is_ok()
    }

    pub async fn switch_profile(&self, profile: ProjectProfile) -> Result<StudioSnapshot> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(StudioCmd::SwitchProfile {
                profile: Box::new(profile),
                reply,
            })
            .await
            .map_err(|_| StudioError::ActorClosed)?;
        rx.await.map_err(|_| StudioError::ActorClosed)?
    }

    pub async fn set_tab(&self, tab: StudioTab) -> Result<StudioSnapshot> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(StudioCmd::SetTab { tab, reply })
            .await
            .map_err(|_| StudioError::ActorClosed)?;
        rx.await.map_err(|_| StudioError::ActorClosed)
    }

    pub async fn set_theme(&self, theme: ThemeKind) -> Result<StudioSnapshot> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(StudioCmd::SetTheme { theme, reply })
            .await
            .map_err(|_| StudioError::ActorClosed)?;
        rx.await.map_err(|_| StudioError::ActorClosed)
    }

    pub async fn start_watch(&self, enable_mic: bool) -> Result<String> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(StudioCmd::StartWatch { enable_mic, reply })
            .await
            .map_err(|_| StudioError::ActorClosed)?;
        rx.await.map_err(|_| StudioError::ActorClosed)?
    }

    pub async fn stop_all_sensors(&self) -> Result<StudioSnapshot> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(StudioCmd::StopAllSensors { reply })
            .await
            .map_err(|_| StudioError::ActorClosed)?;
        rx.await.map_err(|_| StudioError::ActorClosed)
    }

    pub async fn set_mic_state(&self, live: bool, muted: bool) -> Result<StudioSnapshot> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(StudioCmd::SetMicState { live, muted, reply })
            .await
            .map_err(|_| StudioError::ActorClosed)?;
        rx.await.map_err(|_| StudioError::ActorClosed)
    }

    pub async fn record_watch_event(&self, kind: WatchEventKind) -> Result<Option<u64>> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(StudioCmd::RecordWatchEvent { kind, reply })
            .await
            .map_err(|_| StudioError::ActorClosed)?;
        rx.await.map_err(|_| StudioError::ActorClosed)
    }

    pub async fn spawn_helper_browser(&self, command: Command) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(StudioCmd::SpawnHelperBrowser { command, reply })
            .await
            .map_err(|_| StudioError::ActorClosed)?;
        rx.await.map_err(|_| StudioError::ActorClosed)?
    }

    pub async fn prepare_staging(&self, session_id: CanonicalProblemId) -> Result<StagingLease> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(StudioCmd::PrepareStaging { session_id, reply })
            .await
            .map_err(|_| StudioError::ActorClosed)?;
        rx.await.map_err(|_| StudioError::ActorClosed)?
    }

    pub async fn finalize_staging(
        &self,
        session_id: CanonicalProblemId,
        generation: RunGeneration,
        input: FinalizeStagingInput,
    ) -> Result<(ApprovalViewModel, PatchDiffBundle)> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(StudioCmd::FinalizeStaging {
                session_id,
                generation,
                input,
                reply,
            })
            .await
            .map_err(|_| StudioError::ActorClosed)?;
        rx.await.map_err(|_| StudioError::ActorClosed)?
    }

    /// Creates a [`StudioBridgeService`] adapter implementing [`wingwalk_bridge::BridgeService`].
    #[must_use]
    pub fn bridge_service(&self) -> Arc<StudioBridgeService> {
        Arc::new(StudioBridgeService {
            actor: self.clone(),
        })
    }
}

/// [`wingwalk_bridge::BridgeService`] implementation delegating cleanly to [`StudioActorHandle`]
/// and executing real multi-seat deliberations through `wingwalk-council::DeliberationEngine`.
#[derive(Clone)]
pub struct StudioBridgeService {
    actor: StudioActorHandle,
}

impl BridgeService for StudioBridgeService {
    fn health<'a>(
        &'a self,
        ctx: RequestContext,
    ) -> BoxFuture<'a, std::result::Result<Value, BridgeError>> {
        Box::pin(async move {
            let (reply, rx) = oneshot::channel();
            self.actor
                .tx
                .send(StudioCmd::BridgeHealth { ctx, reply })
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
            rx.await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))
        })
    }

    fn metrics<'a>(
        &'a self,
        _ctx: RequestContext,
    ) -> BoxFuture<'a, std::result::Result<Value, BridgeError>> {
        Box::pin(async move {
            let (reply, rx) = oneshot::channel();
            self.actor
                .tx
                .send(StudioCmd::BridgeMetrics { reply })
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
            rx.await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))
        })
    }

    fn studio_state<'a>(
        &'a self,
        ctx: RequestContext,
    ) -> BoxFuture<'a, std::result::Result<Value, BridgeError>> {
        Box::pin(async move {
            let (reply, rx) = oneshot::channel();
            self.actor
                .tx
                .send(StudioCmd::BridgeStudioState {
                    mutations_enabled: ctx.mutations_enabled,
                    reply,
                })
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
            rx.await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))
        })
    }

    fn switch_studio_profile<'a>(
        &'a self,
        ctx: RequestContext,
        body: Value,
    ) -> BoxFuture<'a, std::result::Result<Value, BridgeError>> {
        Box::pin(async move {
            let (reply, rx) = oneshot::channel();
            self.actor
                .tx
                .send(StudioCmd::BridgeSwitchProfile {
                    body,
                    mutations_enabled: ctx.mutations_enabled,
                    reply,
                })
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
            rx.await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?
        })
    }

    fn watch_start<'a>(
        &'a self,
        _ctx: RequestContext,
        body: Value,
    ) -> BoxFuture<'a, std::result::Result<Value, BridgeError>> {
        Box::pin(async move {
            let (reply, rx) = oneshot::channel();
            self.actor
                .tx
                .send(StudioCmd::BridgeWatchStart { body, reply })
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
            rx.await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?
        })
    }

    fn watch_event<'a>(
        &'a self,
        _ctx: RequestContext,
        body: Value,
    ) -> BoxFuture<'a, std::result::Result<Value, BridgeError>> {
        Box::pin(async move {
            let (reply, rx) = oneshot::channel();
            self.actor
                .tx
                .send(StudioCmd::BridgeWatchEvent { body, reply })
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
            rx.await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?
        })
    }

    fn watch_stop<'a>(
        &'a self,
        _ctx: RequestContext,
        _body: Value,
    ) -> BoxFuture<'a, std::result::Result<Value, BridgeError>> {
        Box::pin(async move {
            let (reply, rx) = oneshot::channel();
            self.actor
                .tx
                .send(StudioCmd::BridgeWatchStop { reply })
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
            rx.await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))
        })
    }

    fn watch_panic_discard<'a>(
        &'a self,
        _ctx: RequestContext,
        _body: Value,
    ) -> BoxFuture<'a, std::result::Result<Value, BridgeError>> {
        Box::pin(async move {
            let (reply, rx) = oneshot::channel();
            self.actor
                .tx
                .send(StudioCmd::BridgeWatchPanicDiscard { reply })
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
            rx.await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))
        })
    }

    fn list_sessions<'a>(
        &'a self,
        _ctx: RequestContext,
    ) -> BoxFuture<'a, std::result::Result<Value, BridgeError>> {
        Box::pin(async move {
            let (reply, rx) = oneshot::channel();
            self.actor
                .tx
                .send(StudioCmd::BridgeListSessions { reply })
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
            rx.await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))
        })
    }

    fn get_session<'a>(
        &'a self,
        _ctx: RequestContext,
        canonical_id: String,
    ) -> BoxFuture<'a, std::result::Result<Value, BridgeError>> {
        Box::pin(async move {
            let (reply, rx) = oneshot::channel();
            self.actor
                .tx
                .send(StudioCmd::BridgeGetSession {
                    canonical_id,
                    reply,
                })
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
            rx.await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))
        })
    }

    fn delete_session<'a>(
        &'a self,
        _ctx: RequestContext,
        canonical_id: String,
    ) -> BoxFuture<'a, std::result::Result<Value, BridgeError>> {
        Box::pin(async move {
            let (reply, rx) = oneshot::channel();
            self.actor
                .tx
                .send(StudioCmd::BridgeDeleteSession {
                    canonical_id,
                    reply,
                })
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
            rx.await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))
        })
    }

    fn explain<'a>(
        &'a self,
        _ctx: RequestContext,
        body: Value,
    ) -> BoxFuture<'a, std::result::Result<Value, BridgeError>> {
        Box::pin(async move {
            // Stage 1: Fast actor state prep (canonical ID + generation fence).
            let (reply, rx) = oneshot::channel();
            self.actor
                .tx
                .send(StudioCmd::BridgeBeginExplain { body, reply })
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
            let prep = rx
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))??;

            // Stage 2: Execute real multi-seat DeliberationEngine off-actor!
            let ctrl = DeliberationControl {
                cancel_rx: prep.cancel_rx,
                workspace_root: Some(prep.workspace_root),
                ..Default::default()
            };
            match self.actor.council.explain(prep.request, ctrl).await {
                Ok(output) => {
                    let (f_reply, f_rx) = oneshot::channel();
                    self.actor
                        .tx
                        .send(StudioCmd::BridgeFinishExplain {
                            cid: prep.cid,
                            generation: prep.generation,
                            diagnosis: Box::new(output.diagnosis),
                            trace_id: output.trace.trace_id,
                            reply: f_reply,
                        })
                        .await
                        .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
                    f_rx.await
                        .map_err(|_| BridgeError::Internal("studio actor closed".into()))
                }
                Err(e) => {
                    let err_msg = e.to_string();
                    let (f_reply, f_rx) = oneshot::channel();
                    let _ = self
                        .actor
                        .tx
                        .send(StudioCmd::BridgeFailExplain {
                            cid: prep.cid,
                            generation: prep.generation,
                            error: err_msg.clone(),
                            reply: f_reply,
                        })
                        .await;
                    let _ = f_rx.await;
                    Err(BridgeError::Internal(format!(
                        "council deliberation failed: {err_msg}"
                    )))
                }
            }
        })
    }

    fn stage_repair<'a>(
        &'a self,
        _ctx: RequestContext,
        body: Value,
    ) -> BoxFuture<'a, std::result::Result<Value, BridgeError>> {
        Box::pin(async move {
            let (reply, rx) = oneshot::channel();
            self.actor
                .tx
                .send(StudioCmd::BridgeStageRepair { body, reply })
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
            rx.await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?
        })
    }

    fn approve_repair<'a>(
        &'a self,
        _ctx: RequestContext,
        body: Value,
        gate_receipt: Option<GateApprovalReceipt>,
    ) -> BoxFuture<'a, std::result::Result<Value, BridgeError>> {
        Box::pin(async move {
            let (reply, rx) = oneshot::channel();
            self.actor
                .tx
                .send(StudioCmd::BridgeApproveRepair {
                    body,
                    gate_receipt,
                    reply,
                })
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
            rx.await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?
        })
    }

    fn reject_repair<'a>(
        &'a self,
        _ctx: RequestContext,
        body: Value,
    ) -> BoxFuture<'a, std::result::Result<Value, BridgeError>> {
        Box::pin(async move {
            let (reply, rx) = oneshot::channel();
            self.actor
                .tx
                .send(StudioCmd::BridgeRejectRepair { body, reply })
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
            rx.await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?
        })
    }

    fn revert_repair<'a>(
        &'a self,
        _ctx: RequestContext,
        body: Value,
        gate_receipt: Option<GateApprovalReceipt>,
    ) -> BoxFuture<'a, std::result::Result<Value, BridgeError>> {
        Box::pin(async move {
            let (reply, rx) = oneshot::channel();
            self.actor
                .tx
                .send(StudioCmd::BridgeRevertRepair {
                    body,
                    gate_receipt,
                    reply,
                })
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
            rx.await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?
        })
    }

    fn deploy<'a>(
        &'a self,
        _ctx: RequestContext,
        body: Value,
        gate_receipt: Option<GateApprovalReceipt>,
    ) -> BoxFuture<'a, std::result::Result<Value, BridgeError>> {
        Box::pin(async move {
            let (reply, rx) = oneshot::channel();
            self.actor
                .tx
                .send(StudioCmd::BridgeDeploy {
                    body,
                    gate_receipt,
                    reply,
                })
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
            rx.await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?
        })
    }

    fn store_media<'a>(
        &'a self,
        _ctx: RequestContext,
        mime_type: String,
        filename: Option<String>,
        bytes: Vec<u8>,
    ) -> BoxFuture<'a, std::result::Result<MediaUploadResult, BridgeError>> {
        Box::pin(async move {
            let (reply, rx) = oneshot::channel();
            self.actor
                .tx
                .send(StudioCmd::BridgeStoreMedia {
                    mime_type,
                    filename,
                    bytes,
                    reply,
                })
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
            rx.await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))
        })
    }

    fn challenge_context<'a>(
        &'a self,
        _ctx: RequestContext,
        intent: ActionIntent,
        canonical_id: Option<String>,
    ) -> BoxFuture<'a, std::result::Result<ChallengeWysiwysContext, BridgeError>> {
        Box::pin(async move {
            let (reply, rx) = oneshot::channel();
            self.actor
                .tx
                .send(StudioCmd::BridgeChallengeContext {
                    intent,
                    canonical_id,
                    reply,
                })
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
            rx.await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))
        })
    }

    fn connect_surface<'a>(
        &'a self,
        _ctx: RequestContext,
        body: Value,
    ) -> BoxFuture<'a, std::result::Result<Value, BridgeError>> {
        Box::pin(async move {
            let (reply, rx) = oneshot::channel();
            self.actor
                .tx
                .send(StudioCmd::BridgeConnectSurface { body, reply })
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
            rx.await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?
        })
    }

    fn disconnect_surface<'a>(
        &'a self,
        _ctx: RequestContext,
        _body: Value,
    ) -> BoxFuture<'a, std::result::Result<Value, BridgeError>> {
        Box::pin(async move {
            let (reply, rx) = oneshot::channel();
            self.actor
                .tx
                .send(StudioCmd::BridgeDisconnectSurface { reply })
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
            rx.await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))
        })
    }

    fn latest_surface_frame<'a>(
        &'a self,
        _ctx: RequestContext,
    ) -> BoxFuture<'a, std::result::Result<Option<SurfaceFrameResponse>, BridgeError>> {
        Box::pin(async move {
            // 1. Zero-copy check of `FrameSlot` (screen / device / native capture).
            if let Some(frame) = self.actor.frame_slot.latest_ref() {
                let png = encode_frame_to_png(&frame).map_err(BridgeError::Internal)?;
                return Ok(Some(SurfaceFrameResponse {
                    mime_type: "image/png".to_owned(),
                    bytes: png,
                    seq: frame.seq,
                    width: frame.width,
                    height: frame.height,
                }));
            }
            // 2. Fallback to encoded JPEG stream emitted by `wingwalk-helper browser`.
            let enc = self
                .actor
                .encoded_frame
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            Ok(enc)
        })
    }

    fn capture_region<'a>(
        &'a self,
        _ctx: RequestContext,
        body: Value,
    ) -> BoxFuture<'a, std::result::Result<Value, BridgeError>> {
        Box::pin(async move {
            let (reply, rx) = oneshot::channel();
            self.actor
                .tx
                .send(StudioCmd::BridgeCaptureRegion { body, reply })
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
            rx.await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?
        })
    }

    fn transcribe_voice<'a>(
        &'a self,
        _ctx: RequestContext,
        body: Value,
    ) -> BoxFuture<'a, std::result::Result<Value, BridgeError>> {
        Box::pin(async move {
            let (reply, rx) = oneshot::channel();
            self.actor
                .tx
                .send(StudioCmd::BridgePrepareTranscribeVoice { body, reply })
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
            let prepared = rx
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))??;

            tokio::task::spawn_blocking(move || execute_transcribe_voice_blocking(prepared))
                .await
                .map_err(|e| {
                    BridgeError::Internal(format!("voice transcription task failed: {e}"))
                })?
        })
    }
}

fn validate_surface_url_ssrf(raw: &str) -> std::result::Result<String, BridgeError> {
    let valid =
        validate_device_http_url(raw).map_err(|e| BridgeError::BadRequest(e.to_string()))?;
    let lower = valid.to_ascii_lowercase();
    let rest = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .unwrap_or("");
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = if let Some(v6) = authority.strip_prefix('[') {
        v6.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if host == "169.254.169.254"
        || host.starts_with("169.254.")
        || host == "metadata.google.internal"
        || host == "metadata.goog"
        || host == "fd00:ec2::254"
    {
        return Err(BridgeError::Forbidden(format!(
            "SSRF guard blocked link-local/cloud metadata host `{host}`"
        )));
    }
    Ok(valid)
}

fn spawn_browser_frame_reader(
    stdout: std::process::ChildStdout,
    encoded_slot: Arc<Mutex<Option<SurfaceFrameResponse>>>,
) {
    let _ = std::thread::Builder::new()
        .name("wingwalk-browser-frames".into())
        .spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            let mut seq: u64 = 0;
            loop {
                line.clear();
                let Ok(n) = reader.read_line(&mut line) else {
                    break;
                };
                if n == 0 {
                    break;
                }
                let mut parts = line.split_whitespace();
                let Some(kind) = parts.next() else {
                    continue;
                };
                let Some(len) = parts.next().and_then(|s| s.parse::<usize>().ok()) else {
                    continue;
                };
                if len == 0 || len > 16 * 1024 * 1024 {
                    break;
                }
                let mut payload = vec![0u8; len];
                if reader.read_exact(&mut payload).is_err() {
                    break;
                }
                if kind == "WWFRAME" {
                    seq = seq.saturating_add(1);
                    let mut guard = encoded_slot.lock().unwrap_or_else(|e| e.into_inner());
                    *guard = Some(SurfaceFrameResponse {
                        mime_type: "image/jpeg".to_owned(),
                        bytes: payload,
                        seq,
                        width: 1280,
                        height: 800,
                    });
                }
            }
        });
}

fn handle_bridge_connect_surface(
    actor: &mut StudioActor,
    body: &Value,
) -> std::result::Result<Value, BridgeError> {
    let raw_kind = body
        .get("kind")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            BridgeError::BadRequest(
                "missing `kind` (expected `screen`, `browser`, `ssh_pty`, or `device`)".into(),
            )
        })?;
    let label_opt = body
        .get("label")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    // Validate parameters BEFORE tearing down any previously active surface!
    enum ParsedSurfaceTarget {
        Screen {
            label: String,
        },
        Browser {
            url: String,
            label: String,
        },
        SshPty {
            transport: SshMuxTransport,
            host_display: String,
            label: String,
        },
        Device {
            surface: DeviceSurface,
            url: String,
            label: String,
        },
    }

    let parsed = match raw_kind.to_ascii_lowercase().as_str() {
        "screen" | "local_desktop" => ParsedSurfaceTarget::Screen {
            label: label_opt.unwrap_or_else(|| "Local Screen".to_owned()),
        },
        "browser" => {
            let raw_url = body
                .get("url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("http://127.0.0.1");
            let url = validate_surface_url_ssrf(raw_url)?;
            ParsedSurfaceTarget::Browser {
                label: label_opt.unwrap_or_else(|| format!("Browser ({url})")),
                url,
            }
        }
        "ssh_pty" | "ssh" | "ssh_terminal" => {
            let host = body
                .get("host")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| BridgeError::BadRequest("ssh_pty surface requires `host`".into()))?
                .to_owned();
            let user = body
                .get("user")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let port = match body.get("port") {
                Some(v) if !v.is_null() => {
                    let p = v.as_u64().ok_or_else(|| {
                        BridgeError::BadRequest(
                            "ssh_pty `port` must be an integer 1..=65535".into(),
                        )
                    })?;
                    if p == 0 || p > u64::from(u16::MAX) {
                        return Err(BridgeError::BadRequest(
                            "ssh_pty `port` out of range (1..=65535)".into(),
                        ));
                    }
                    Some(p as u16)
                }
                _ => None,
            };
            let host_display = match (&user, port) {
                (Some(u), Some(p)) => format!("{u}@{host}:{p}"),
                (Some(u), None) => format!("{u}@{host}"),
                (None, Some(p)) => format!("{host}:{p}"),
                (None, None) => host.clone(),
            };
            let transport = SshMuxTransport::new(SshMuxConfig {
                host,
                user,
                port,
                identity_file: None,
                control_dir: actor.profile.journal_dir.join("ssh-mux"),
                control_persist_secs: 60,
                host_key_policy: HostKeyPolicy::TofuPinned { expected: None },
                reconnect: ReconnectPolicy::default(),
            })
            .map_err(|e| BridgeError::BadRequest(e.to_string()))?;
            ParsedSurfaceTarget::SshPty {
                transport,
                label: label_opt.unwrap_or_else(|| format!("SSH ({host_display})")),
                host_display,
            }
        }
        "device" | "device_stream" => {
            let raw_url = body
                .get("url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| BridgeError::BadRequest("device surface requires `url`".into()))?;
            let url = validate_surface_url_ssrf(raw_url)?;
            let label = label_opt.unwrap_or_else(|| format!("Device ({url})"));
            let surface = DeviceSurface::new(&label, &url, Arc::new(NoopDeviceMediaAdapter))
                .map_err(|e| BridgeError::BadRequest(e.to_string()))?;
            ParsedSurfaceTarget::Device {
                surface,
                url,
                label,
            }
        }
        other => {
            return Err(BridgeError::BadRequest(format!(
                "unsupported surface kind `{other}` (expected `screen`, `browser`, `ssh_pty`, or `device`)"
            )));
        }
    };

    // Always cleanly stop any previously active surface first!
    actor.disconnect_surface_internal();

    match parsed {
        ParsedSurfaceTarget::Screen { label } => {
            actor.frame_slot.set_status(true, None);
            actor.safety.surface_kind = SurfaceKind::LocalDesktop;
            actor.safety.remote_host = None;
            actor.active_surface = ActiveSurfaceState {
                connected: true,
                kind: "screen".to_owned(),
                surface_kind: SurfaceKind::LocalDesktop,
                label,
                target: None,
                warning: None,
            };
        }
        ParsedSurfaceTarget::Browser { url, label } => {
            let mut warning = None;
            if let Some(helper_bin) = locate_wingwalk_helper() {
                let mut cmd = Command::new(helper_bin);
                cmd.args([
                    "browser", "--url", &url, "--width", "1280", "--height", "800", "--fps", "6",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped());
                match SupervisedChild::spawn(cmd) {
                    Ok(mut child) => {
                        if let Some(stdout) = child.child_mut().and_then(|c| c.stdout.take()) {
                            spawn_browser_frame_reader(stdout, Arc::clone(&actor.encoded_frame));
                        }
                        actor.helper_browser = Some(child);
                    }
                    Err(e) => {
                        warning = Some(format!(
                            "failed to spawn wingwalk-helper browser ({e}); surface slot attached without live helper"
                        ));
                    }
                }
            } else {
                warning = Some(
                    "wingwalk-helper binary not installed; browser surface attached in slot-only mode"
                        .to_owned(),
                );
            }
            actor.frame_slot.set_status(true, None);
            actor.safety.surface_kind = SurfaceKind::Browser;
            actor.safety.remote_host = Some(url.clone());
            actor.active_surface = ActiveSurfaceState {
                connected: true,
                kind: "browser".to_owned(),
                surface_kind: SurfaceKind::Browser,
                label,
                target: Some(url),
                warning,
            };
        }
        ParsedSurfaceTarget::SshPty {
            transport,
            host_display,
            label,
        } => {
            actor.ssh_transport = Some(transport);
            actor.frame_slot.set_status(true, None);
            actor.safety.surface_kind = SurfaceKind::SshTerminal;
            actor.safety.remote_host = Some(host_display.clone());
            actor.active_surface = ActiveSurfaceState {
                connected: true,
                kind: "ssh_pty".to_owned(),
                surface_kind: SurfaceKind::SshTerminal,
                label,
                target: Some(host_display),
                warning: None,
            };
        }
        ParsedSurfaceTarget::Device {
            surface,
            url,
            label,
        } => {
            actor.device_surface = Some(surface);
            actor.frame_slot.set_status(true, None);
            actor.safety.surface_kind = SurfaceKind::DeviceStream;
            actor.safety.remote_host = Some(url.clone());
            actor.active_surface = ActiveSurfaceState {
                connected: true,
                kind: "device".to_owned(),
                surface_kind: SurfaceKind::DeviceStream,
                label,
                target: Some(url),
                warning: None,
            };
        }
    }

    Ok(actor.active_surface_json())
}

fn handle_bridge_capture_region(
    actor: &mut StudioActor,
    body: &Value,
) -> std::result::Result<Value, BridgeError> {
    let get_f32 = |keys: &[&str]| -> Option<f32> {
        for k in keys {
            if let Some(v) = body.get(*k).and_then(Value::as_f64) {
                return Some(v as f32);
            }
        }
        None
    };
    let x = get_f32(&["x", "xPt"]).ok_or_else(|| BridgeError::BadRequest("missing `x`".into()))?;
    let y = get_f32(&["y", "yPt"]).ok_or_else(|| BridgeError::BadRequest("missing `y`".into()))?;
    let w = get_f32(&["w", "width", "widthPt"])
        .ok_or_else(|| BridgeError::BadRequest("missing `w`".into()))?;
    let h = get_f32(&["h", "height", "heightPt"])
        .ok_or_else(|| BridgeError::BadRequest("missing `h`".into()))?;
    let scale = get_f32(&["scaleFactor", "scale"]).unwrap_or(1.0);

    if !x.is_finite()
        || !y.is_finite()
        || !w.is_finite()
        || !h.is_finite()
        || !scale.is_finite()
        || x < 0.0
        || y < 0.0
        || w <= 0.0
        || h <= 0.0
        || scale <= 0.0
        || scale > 8.0
    {
        return Err(BridgeError::BadRequest(
            "invalid region bounds: x,y must be >= 0 and w,h must be > 0".into(),
        ));
    }

    let region = SelectionRegion::new(x, y, w, h, scale);
    let (png_bytes, out_w, out_h, has_live_frame) = if let Some(frame) =
        actor.frame_slot.latest_ref()
    {
        let (png, cw, ch) = crop_frame_to_png(&frame, &region).map_err(BridgeError::BadRequest)?;
        (png, cw, ch, true)
    } else {
        // Headless/no-frame fallback: produce a compact valid PNG marker while recording exact region bounds.
        let rw = (w * scale).round().clamp(1.0, 4096.0) as u32;
        let rh = (h * scale).round().clamp(1.0, 4096.0) as u32;
        let stub_rgba = [24u8, 34, 52, 255].repeat(4 * 4);
        let png = encode_rgba_to_png(4, 4, &stub_rgba).map_err(BridgeError::Internal)?;
        (png, rw, rh, false)
    };

    let media_id = format!("media-{}", random_hex(8));
    let sha256 = sha256_hex(&png_bytes);
    let bytes_len = png_bytes.len();
    let meta = MediaUploadResult {
        media_ref_id: media_id.clone(),
        sha256: sha256.clone(),
        bytes: bytes_len,
        mime_type: "image/png".to_owned(),
    };
    actor.media_store.insert(
        media_id.clone(),
        StoredMediaItem {
            meta,
            filename: Some(format!("capture-{out_w}x{out_h}.png")),
            bytes: png_bytes,
        },
    );

    let result = json!({
        "mediaId": media_id,
        "mimeType": "image/png",
        "bytes": bytes_len,
        "sha256": sha256,
        "width": out_w,
        "height": out_h,
        "hasLiveFrame": has_live_frame,
        "region": {
            "x": x,
            "y": y,
            "w": w,
            "h": h,
            "scaleFactor": scale,
        },
    });

    if let Some(cid_raw) = body
        .get("canonicalId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        actor
            .session_captures
            .insert(cid_raw.to_owned(), result.clone());
    }

    Ok(result)
}

fn prepare_bridge_transcribe_voice(
    actor: &StudioActor,
    body: &Value,
) -> std::result::Result<PreparedTranscribeInput, BridgeError> {
    let locale = body
        .get("locale")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 32
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
        .unwrap_or("en-US")
        .to_owned();

    if let Some(media_id) = body
        .get("mediaId")
        .or_else(|| body.get("mediaRefId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let item = actor
            .media_store
            .get(media_id)
            .ok_or_else(|| BridgeError::BadRequest(format!("unknown mediaId `{media_id}`")))?;
        if !item.meta.mime_type.eq_ignore_ascii_case("audio/wav") {
            return Err(BridgeError::BadRequest(format!(
                "mediaId `{media_id}` has mime `{}`; expected `audio/wav`",
                item.meta.mime_type
            )));
        }
        return Ok(PreparedTranscribeInput::MediaBytes {
            media_id: media_id.to_owned(),
            bytes: item.bytes.clone(),
            journal_dir: actor.profile.journal_dir.clone(),
            locale,
        });
    }

    if let Some(raw_path) = body
        .get("wavPath")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let p = PathBuf::from(raw_path);
        let meta = std::fs::symlink_metadata(&p)
            .map_err(|_| BridgeError::BadRequest(format!("wavPath not found: `{raw_path}`")))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(BridgeError::BadRequest(
                "wavPath must be a regular non-symlink WAV file".into(),
            ));
        }
        let header = std::fs::read(&p)
            .map_err(|e| BridgeError::BadRequest(format!("failed to read wavPath: {e}")))?;
        if header.len() < 12 || &header[0..4] != b"RIFF" || &header[8..12] != b"WAVE" {
            return Err(BridgeError::BadRequest(
                "wavPath failed RIFF/WAVE magic-byte verification".into(),
            ));
        }
        return Ok(PreparedTranscribeInput::WavFile { path: p, locale });
    }

    Err(BridgeError::BadRequest(
        "transcribe requires `mediaId` (uploaded audio/wav) or `wavPath`".into(),
    ))
}

fn execute_transcribe_voice_blocking(
    input: PreparedTranscribeInput,
) -> std::result::Result<Value, BridgeError> {
    let helper_bin = locate_wingwalk_helper().ok_or_else(|| {
        BridgeError::Internal(
            "wingwalk-helper binary not found; on-device STT unavailable (zero runtime swiftc JIT)"
                .into(),
        )
    })?;

    match input {
        PreparedTranscribeInput::MediaBytes {
            media_id,
            bytes,
            journal_dir,
            locale,
        } => {
            let stt_dir = journal_dir.join("stt-tmp");
            ensure_private_dir(&stt_dir)
                .map_err(|e| BridgeError::Internal(format!("stt temp dir error: {e}")))?;
            let tmp_wav = stt_dir.join(format!("stt-{}.wav", random_hex(8)));
            write_private_file(&tmp_wav, &bytes)
                .map_err(|e| BridgeError::Internal(format!("stt temp wav write error: {e}")))?;
            let stt_res =
                transcribe_via_helper(&helper_bin, &tmp_wav, &locale, Duration::from_secs(30));
            let _ = std::fs::remove_file(&tmp_wav);
            let payload = stt_res.map_err(|e| BridgeError::Internal(e.to_string()))?;
            Ok(json!({
                "text": payload.text,
                "segments": payload.segments,
                "warning": payload.warning,
                "onDevice": payload.on_device,
                "locale": locale,
                "mediaId": media_id,
            }))
        }
        PreparedTranscribeInput::WavFile { path, locale } => {
            let payload =
                transcribe_via_helper(&helper_bin, &path, &locale, Duration::from_secs(30))
                    .map_err(|e| BridgeError::Internal(e.to_string()))?;
            Ok(json!({
                "text": payload.text,
                "segments": payload.segments,
                "warning": payload.warning,
                "onDevice": payload.on_device,
                "locale": locale,
                "mediaId": Value::Null,
            }))
        }
    }
}

fn prepare_bridge_explain(
    actor: &mut StudioActor,
    body: &Value,
) -> std::result::Result<PreparedExplain, BridgeError> {
    let cid = actor
        .canonicalize_explain_body(body)
        .map_err(|e| BridgeError::BadRequest(e.to_string()))?;
    let (generation, cancel_rx) = actor.workspace.start_explain(&cid);

    let title = body
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or("Studio Problem")
        .to_owned();
    let user_prompt = body
        .get("userPrompt")
        .or_else(|| body.get("description"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let is_warn = body
        .get("isWarningOrError")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let deliberation = match body
        .get("deliberation")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("parallel") => DeliberationMode::Parallel,
        Some("collaborate") => DeliberationMode::Collaborate,
        _ => DeliberationMode::Murderboard,
    };

    let subject = CalloutSubjectInput {
        element_id: body
            .get("elementId")
            .or_else(|| body.get("selector"))
            .and_then(Value::as_str)
            .unwrap_or("studio:cockpit")
            .to_owned(),
        title,
        category: body
            .get("category")
            .and_then(Value::as_str)
            .unwrap_or("Studio")
            .to_owned(),
        current_value: body
            .get("currentValue")
            .or_else(|| body.get("targetUrl"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        ui_hint: user_prompt.clone().unwrap_or_default(),
        is_warning_or_error: is_warn,
        visual: None,
        watch: None,
    };

    let request = ExplainRequest {
        subject,
        routing: RoutingMode::CouncilAll,
        deliberation,
        user_prompt,
        prior_turns: Vec::new(),
        app_context: body.get("appContext").cloned().unwrap_or_else(
            || json!({ "workspace": actor.profile.workspace_root.display().to_string() }),
        ),
        exclude_seat_id: None,
        selected_seats: Vec::new(),
        seat_count: None,
        seat_models: BTreeMap::new(),
        seat_efforts: BTreeMap::new(),
        recent_events: Vec::new(),
    };

    Ok(PreparedExplain {
        cid,
        generation,
        cancel_rx,
        workspace_root: actor.profile.workspace_root.clone(),
        request,
    })
}

fn handle_bridge_switch_profile(
    actor: &mut StudioActor,
    body: &Value,
    mutations_enabled: bool,
) -> std::result::Result<Value, BridgeError> {
    let raw_ws = body
        .get("workspace")
        .or_else(|| body.get("workspaceRoot"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| BridgeError::BadRequest("missing workspace path".into()))?;
    let ws_path = PathBuf::from(raw_ws);
    if !ws_path.is_dir() {
        return Err(BridgeError::BadRequest(format!(
            "workspace path is not an existing directory: {raw_ws}"
        )));
    }
    let name = body
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| {
            ws_path
                .file_name()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("Workspace")
                .to_owned()
        });
    let id = body
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| {
            name.chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() {
                        c.to_ascii_lowercase()
                    } else {
                        '-'
                    }
                })
                .collect()
        });

    let next_journal = actor
        .profile
        .journal_dir
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(format!("journal-{id}"));
    let next = ProjectProfile::local(id, name, ws_path, next_journal);
    actor
        .switch_profile(next)
        .map_err(|e| BridgeError::Internal(e.to_string()))?;
    Ok(actor.studio_state_json(mutations_enabled))
}

fn handle_bridge_watch_event(
    actor: &mut StudioActor,
    body: &Value,
) -> std::result::Result<Value, BridgeError> {
    if actor.watch_graph.is_none() {
        actor
            .start_watch(false)
            .map_err(|e| BridgeError::Internal(e.to_string()))?;
    }
    let kind: WatchEventKind = if let Ok(parsed) = serde_json::from_value(body.clone()) {
        parsed
    } else {
        match body.get("kind").and_then(Value::as_str).unwrap_or("scroll") {
            "click" | "pointer_click" => WatchEventKind::PointerClick {
                x: body.get("x").and_then(Value::as_f64).unwrap_or(100.0) as f32,
                y: body.get("y").and_then(Value::as_f64).unwrap_or(100.0) as f32,
                button: body
                    .get("button")
                    .and_then(Value::as_str)
                    .unwrap_or("left")
                    .to_owned(),
                target: body
                    .get("target")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            },
            "console" | "console_log" => WatchEventKind::ConsoleLog {
                level: body
                    .get("level")
                    .and_then(Value::as_str)
                    .unwrap_or("error")
                    .to_owned(),
                message: body
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("console event")
                    .to_owned(),
            },
            "network" | "network_request" => WatchEventKind::NetworkRequest {
                method: body
                    .get("method")
                    .and_then(Value::as_str)
                    .unwrap_or("GET")
                    .to_owned(),
                url: body
                    .get("url")
                    .and_then(Value::as_str)
                    .unwrap_or("/api/health")
                    .to_owned(),
                status: body.get("status").and_then(Value::as_u64).map(|v| v as u16),
                duration_ms: body.get("durationMs").and_then(Value::as_u64),
            },
            "layout_shift" => WatchEventKind::LayoutShift {
                score: body.get("score").and_then(Value::as_f64).unwrap_or(0.05) as f32,
                selector: body
                    .get("selector")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            },
            _ => WatchEventKind::Scroll {
                dx: body.get("dx").and_then(Value::as_f64).unwrap_or(0.0) as f32,
                dy: body.get("dy").and_then(Value::as_f64).unwrap_or(40.0) as f32,
            },
        }
    };

    let seq = actor.record_watch_event(kind).unwrap_or(0);
    let anomalies: Vec<Value> = actor
        .watch_graph
        .as_ref()
        .map(|g| {
            detect_causal_anomalies(g)
                .into_iter()
                .filter_map(|a| serde_json::to_value(a.to_protocol()).ok())
                .collect()
        })
        .unwrap_or_default();
    actor.last_watch_anomalies = anomalies.clone();

    Ok(json!({
        "seq": seq,
        "framesCaptured": actor.watch_sensors.frames_captured,
        "anomalies": anomalies,
    }))
}

fn handle_bridge_watch_stop(actor: &mut StudioActor) -> Value {
    let (anomalies, digest, events_count) = if let Some(mut graph) = actor.watch_graph.take() {
        graph.finalize();
        let raw_anomalies = detect_causal_anomalies(&graph);
        let proto: Vec<Value> = raw_anomalies
            .iter()
            .filter_map(|a| serde_json::to_value(a.to_protocol()).ok())
            .collect();
        let digest = graph.render_salient_digest(&raw_anomalies, 4096);
        let count = graph.nodes().len();
        (proto, digest, count)
    } else {
        (Vec::new(), String::new(), 0)
    };
    actor.watch_sensors = WatchSensorState::default();
    actor.last_watch_anomalies = anomalies.clone();

    json!({
        "stopped": true,
        "watchLive": false,
        "micLive": false,
        "eventsCount": events_count,
        "anomalies": anomalies,
        "digest": digest,
    })
}

fn parse_cid_from_body(body: &Value) -> std::result::Result<CanonicalProblemId, BridgeError> {
    let raw = body
        .get("canonicalId")
        .or_else(|| body.get("sessionId"))
        .and_then(Value::as_str)
        .ok_or_else(|| BridgeError::BadRequest("missing canonicalId".into()))?;
    CanonicalProblemId::parse(raw).map_err(|e| BridgeError::BadRequest(e.to_string()))
}

fn handle_bridge_stage_repair(
    actor: &mut StudioActor,
    body: &Value,
) -> std::result::Result<Value, BridgeError> {
    let cid = parse_cid_from_body(body)?;

    // Pre-validate `edits` BEFORE allocating a git worktree so invalid/traversal/empty payloads
    // never spawn a throwaway worktree on disk (F-013).
    let edits_obj = body
        .get("edits")
        .and_then(Value::as_object)
        .filter(|m| !m.is_empty())
        .ok_or_else(|| {
            BridgeError::BadRequest(
                "`edits` must be a non-empty object mapping relative paths to string or null"
                    .into(),
            )
        })?;

    let mut validated_edits: Vec<(PathBuf, Option<&str>)> = Vec::with_capacity(edits_obj.len());
    for (rel_path, content_val) in edits_obj {
        let rel = Path::new(rel_path);
        wingwalk_repair::validate_rel_path(rel)
            .map_err(|e| BridgeError::BadRequest(e.to_string()))?;
        let text_opt = if let Some(text) = content_val.as_str() {
            Some(text)
        } else if content_val.is_null() {
            None
        } else {
            return Err(BridgeError::BadRequest(format!(
                "edit value for `{rel_path}` must be a string or null"
            )));
        };
        validated_edits.push((rel.to_path_buf(), text_opt));
    }

    let (lease, _) = actor
        .workspace
        .prepare_staging(&cid)
        .map_err(|e| BridgeError::Internal(e.to_string()))?;

    let stage_result: std::result::Result<Value, BridgeError> = (|| {
        for (rel, content_opt) in &validated_edits {
            let target = lease.patch_root.join(rel);
            if let Some(text) = content_opt {
                if let Some(parent) = target.parent() {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| BridgeError::Internal(e.to_string()))?;
                }
                std::fs::write(&target, text.as_bytes())
                    .map_err(|e| BridgeError::Internal(e.to_string()))?;
            } else if target.is_file() {
                std::fs::remove_file(&target).map_err(|e| BridgeError::Internal(e.to_string()))?;
            }
        }

        let cached_diag = actor.diagnoses.get(cid.as_str()).cloned();
        let (murderboard_blocked, murderboard_objections, questions_for_user) = match cached_diag {
            Some(ref d) => {
                let qs = if !d.question_for_user.trim().is_empty() {
                    vec![d.question_for_user.clone()]
                } else {
                    Vec::new()
                };
                (d.murderboard_blocked, d.murderboard_objections.clone(), qs)
            }
            None => (false, Vec::new(), Vec::new()),
        };

        let (vm, bundle) = actor
            .workspace
            .finalize_staging(
                &cid,
                lease.generation,
                FinalizeStagingInput {
                    headline: body
                        .get("headline")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                        .or_else(|| cached_diag.as_ref().map(|d| d.fix_title.clone()))
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "Staged repair patch".to_owned()),
                    summary: body
                        .get("summary")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                        .or_else(|| cached_diag.as_ref().map(|d| d.fix_plan.clone()))
                        .unwrap_or_default(),
                    auth_tier: AuthTier::HardwareKeyStrict,
                    gate_kind: ApprovalGateKind::LivePromote,
                    murderboard_blocked,
                    murderboard_objections,
                    questions_for_user,
                    ..Default::default()
                },
            )
            .map_err(|e| BridgeError::BadRequest(e.to_string()))?;

        Ok(json!({
            "staged": true,
            "canonicalId": cid.as_str(),
            "generation": lease.generation.0,
            "patchSha256": vm.patch_sha256,
            "riskTier": vm.risk_tier,
            "diffText": bundle.preview_diff,
            "approval": vm,
        }))
    })();

    if stage_result.is_err() {
        let _ = actor
            .workspace
            .reject_repair(&cid, lease.generation, "staging aborted");
        if lease.isolated_worktree && lease.patch_root.exists() {
            let _ = std::fs::remove_dir_all(&lease.patch_root);
        }
    }

    stage_result
}

fn handle_bridge_approve_repair(
    actor: &mut StudioActor,
    body: &Value,
    gate_receipt: Option<GateApprovalReceipt>,
) -> std::result::Result<Value, BridgeError> {
    let cid = parse_cid_from_body(body)?;
    let (active_gen, staged_sha) = match actor.workspace.session_snapshot(&cid) {
        Some(SessionSnapshot {
            repair:
                RepairState::AwaitingApproval {
                    generation, staged, ..
                },
            ..
        }) => (generation, staged.patch_sha256),
        _ => {
            return Err(BridgeError::BadRequest(
                "session has no staged patch awaiting approval".into(),
            ));
        }
    };
    let approved_sha = body
        .get("patchSha256")
        .and_then(Value::as_str)
        .unwrap_or(&staged_sha);
    let manifest: BackupManifest = actor
        .workspace
        .approve_and_promote(&cid, active_gen, approved_sha)
        .map_err(|e| BridgeError::BadRequest(e.to_string()))?;
    Ok(json!({
        "approved": true,
        "canonicalId": cid.as_str(),
        "backupId": manifest.backup_id,
        "patchSha256": manifest.patch_sha256,
        "gateKeyId": gate_receipt.map(|r| r.key_id),
    }))
}

fn handle_bridge_reject_repair(
    actor: &mut StudioActor,
    body: &Value,
) -> std::result::Result<Value, BridgeError> {
    let cid = parse_cid_from_body(body)?;
    let active_gen = match actor.workspace.session_snapshot(&cid) {
        Some(SessionSnapshot {
            repair:
                RepairState::AwaitingApproval { generation, .. }
                | RepairState::Staging { generation, .. },
            ..
        }) => generation,
        _ => {
            return Err(BridgeError::BadRequest(
                "session has no staged repair to reject".into(),
            ));
        }
    };
    let reason = body
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or("rejected via bridge");
    actor
        .workspace
        .reject_repair(&cid, active_gen, reason)
        .map_err(|e| BridgeError::BadRequest(e.to_string()))?;
    Ok(json!({
        "rejected": true,
        "canonicalId": cid.as_str(),
    }))
}

fn handle_bridge_revert_repair(
    actor: &mut StudioActor,
    body: &Value,
    gate_receipt: Option<GateApprovalReceipt>,
) -> std::result::Result<Value, BridgeError> {
    let cid = parse_cid_from_body(body)?;
    let explicit_backup = body.get("backupId").and_then(Value::as_str);
    let force = body.get("force").and_then(Value::as_bool).unwrap_or(false);
    let outcome = actor
        .workspace
        .undo_repair(&cid, explicit_backup, force)
        .map_err(|e| BridgeError::BadRequest(e.to_string()))?;
    match outcome {
        UndoOutcome::Restored {
            restored_files,
            removed_created_files,
        } => Ok(json!({
            "reverted": true,
            "restoredFiles": restored_files,
            "removedCreatedFiles": removed_created_files,
            "gateKeyId": gate_receipt.map(|r| r.key_id),
        })),
        UndoOutcome::Conflict { conflicting_paths } => Err(BridgeError::BadRequest(format!(
            "undo conflict on user-edited files: {}",
            conflicting_paths.join(", ")
        ))),
    }
}

fn handle_bridge_deploy(
    actor: &mut StudioActor,
    body: &Value,
    gate_receipt: Option<GateApprovalReceipt>,
) -> std::result::Result<Value, BridgeError> {
    if actor.workspace.policy().require_signed_head {
        let expected_tree = body.get("expectedTreeOid").and_then(Value::as_str);
        actor
            .workspace
            .verify_signed_head(expected_tree)
            .map_err(|e| BridgeError::Forbidden(e.to_string()))?;
    }
    Ok(json!({
        "deployed": true,
        "profile": actor.profile.name,
        "uvVerified": gate_receipt.as_ref().map(|r| r.uv_verified),
        "gateKeyId": gate_receipt.map(|r| r.key_id),
    }))
}

fn build_challenge_context(
    actor: &StudioActor,
    intent: ActionIntent,
    canonical_id: Option<String>,
) -> ChallengeWysiwysContext {
    let cid_str = canonical_id.unwrap_or_default();
    if let Ok(cid) = CanonicalProblemId::parse(&cid_str)
        && let Some(SessionSnapshot {
            repair: RepairState::AwaitingApproval { approval_vm, .. },
            ..
        }) = actor.workspace.session_snapshot(&cid)
    {
        return ChallengeWysiwysContext {
            site: actor.profile.id.clone(),
            canonical_id: cid_str,
            workspace_path: approval_vm.workspace_path,
            artifact_digest: approval_vm.patch_sha256,
            risk_tier: approval_vm.risk_tier,
            files: approval_vm.files,
            risk_flags: approval_vm.risk_flags,
            commands_to_run: approval_vm.commands_to_run,
            summary: approval_vm.headline,
        };
    }

    ChallengeWysiwysContext {
        site: actor.profile.id.clone(),
        canonical_id: cid_str,
        workspace_path: actor.profile.workspace_root.display().to_string(),
        artifact_digest: actor
            .workspace
            .repo_identity()
            .head_oid
            .clone()
            .unwrap_or_default(),
        risk_tier: if intent == ActionIntent::Gate2Deploy {
            RiskTier::T3CriticalBlastRadius
        } else {
            RiskTier::T2HighImpact
        },
        files: Vec::new(),
        risk_flags: Vec::new(),
        commands_to_run: actor
            .workspace
            .policy()
            .deploy_cmd
            .clone()
            .map(|argv| vec![wingwalk_repair::shell_quote_argv(&argv)])
            .unwrap_or_default(),
        summary: format!("{} on {}", intent.as_str(), actor.profile.name),
    }
}
