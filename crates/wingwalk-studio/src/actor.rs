#![forbid(unsafe_code)]

//! Single-owner async [`StudioActor`], non-blocking [`StudioActorHandle`],
//! live [`wingwalk_council::DeliberationEngine`] integration (`--sim` / `--live`), and
//! [`StudioBridgeService`] implementing [`wingwalk_bridge::BridgeService`].

mod capture;

mod undo;

use crate::error::{Result, StudioError};
use crate::jobs::{self, Job, Kind};
use crate::png_encode::{
    crop_encoded_image_to_png, crop_frame_to_png, encode_frame_to_png, encoded_image_dimensions,
};
use crate::state::{ProjectProfile, StudioSnapshot, StudioTab};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};
use wingwalk_auth::{ActionIntent, GateApprovalReceipt};
use wingwalk_bridge::service::{CaptureSession, SurfaceFrameResponse};
use wingwalk_bridge::{
    BoxFuture, BridgeError, BridgeService, ChallengeWysiwysContext, MediaUploadResult,
    RequestContext,
};
use wingwalk_core::crypto::{random_hex, sha256_hex};
use wingwalk_core::{Clock, SessionClock};
use wingwalk_council::{
    CalloutSubjectInput, CliAdapter, CliDiscovery, CliModelBackend, DeliberationControl,
    DeliberationEngine, DeliberationOutput, Diagnosis, ExplainRequest, MockModelBackend,
    PatchRequest, SeatSpec, WatchContextInput, find_executable,
};
use wingwalk_egui::{ExecutionMode, SafetyChromeState, WatchSensorState};
use wingwalk_media::FrameSlot;
use wingwalk_platform::{SupervisedChild, locate_wingwalk_helper, transcribe_via_helper};
use wingwalk_protocol::{
    ApprovalGateKind, ApprovalViewModel, AuthTier, CanonicalProblemId, DeliberationMode, RiskTier,
    RoutingMode, SelectionRegion, SurfaceKind, VisualAttachment, WatchEventKind,
};
use wingwalk_repair::{
    BackupManifest, FinalizeStagingInput, PatchDiffBundle, RepairPolicy, RepairState,
    RunGeneration, SessionSnapshot, StagingLease, UndoOutcome, WorkspaceActor,
};
use wingwalk_sandbox::{
    EphemeralSandbox, SandboxContext, confined_build_command, run_command_captured,
    write_private_file,
};
use wingwalk_tokens::ThemeKind;
use wingwalk_transports::{
    DeviceSurface, HostKeyPolicy, NoopDeviceMediaAdapter, ReconnectPolicy, SshMuxConfig,
    SshMuxTransport, validate_device_http_url,
};
use wingwalk_watch::{
    HybridProblemCanonicalizer, ProblemInput, WatchCausalGraph, detect_causal_anomalies,
};

/// Maximum total binary bytes retained in `StudioActor::media_store` (64 MiB LRU/FIFO cap).
pub(crate) const MAX_MEDIA_STORE_BYTES: usize = 64 * 1024 * 1024;
/// Maximum header line length accepted from `wingwalk-helper browser` stdout (`WWFRAME <len>\n`).
const MAX_HELPER_HEADER_LINE_BYTES: usize = 256;
/// Maximum deploy subprocess execution timeout.
const DEPLOY_CMD_TIMEOUT: Duration = Duration::from_secs(120);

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
    /// `--live` was requested explicitly but zero AI CLI binaries were discovered on PATH.
    /// Never silently falls back to `Sim` (`MockModelBackend`).
    LiveUnavailable(String),
}

impl StudioCouncilEngine {
    fn new(
        mode: CouncilRunMode,
        clock: Arc<dyn Clock>,
        profile: &ProjectProfile,
    ) -> (Self, CouncilRunMode, Option<String>) {
        if mode == CouncilRunMode::Live {
            let real_home = wingwalk_sandbox::home_dir();
            let discovery = CliDiscovery::detect(real_home.as_deref());
            let config = &profile.config.council;
            let seats = configured_live_seats(config);
            let mut sandbox_ctx = SandboxContext::new()
                .with_real_home(real_home)
                .with_blocked_bridge_port(profile.config.bridge.port);
            // Only the launching operator can supply a restricted proxy. Projects cannot
            // select a local port. Linux stays in a separate network namespace.
            if cfg!(target_os = "macos")
                && let Ok(port) = std::env::var("WINGWALK_COUNCIL_PROXY_PORT")
                && let Ok(port) = port.parse::<u16>()
                && port >= 1024
                && port != profile.config.bridge.port
            {
                sandbox_ctx = sandbox_ctx.with_egress_proxy_port(port);
            }
            let offline = sandbox_ctx.egress_proxy_port.is_none();
            let backend = Arc::new(CliModelBackend::new(discovery, seats, sandbox_ctx));
            if !wingwalk_council::ModelBackend::available_seats(backend.as_ref()).is_empty() {
                let engine = DeliberationEngine::new(backend)
                    .with_clock(clock)
                    .with_deadlines(wingwalk_council::DeliberationDeadlines {
                        parallel_secs: config.fast_timeout_secs,
                        collaborate_secs: config.collaborate_timeout_secs,
                        murderboard_secs: config.murderboard_timeout_secs,
                    });
                return (Self::Live(engine),CouncilRunMode::Live,offline.then(||"Live providers are confined offline. Network providers require an operator-controlled proxy on macOS.".into()));
            }
            let warn="No enabled, installed council seats. Configure [[council.seats]] before using --live.".to_owned();
            eprintln!("WARNING: {warn}");
            return (
                Self::LiveUnavailable(warn.clone()),
                CouncilRunMode::Live,
                Some(warn),
            );
        }
        let backend = Arc::new(MockModelBackend::default().without_recording());
        let engine = DeliberationEngine::new(backend).with_clock(clock);
        (Self::Sim(engine), CouncilRunMode::Sim, None)
    }

    async fn explain(
        &self,
        req: ExplainRequest,
        ctrl: DeliberationControl,
    ) -> std::result::Result<DeliberationOutput, BridgeError> {
        use wingwalk_council::CouncilError;
        match self {
            Self::Sim(e) => e.explain(req, ctrl).await,
            Self::Live(e) => e.explain(req, ctrl).await,
            Self::LiveUnavailable(reason) => {
                return Err(BridgeError::ServiceUnavailable(reason.clone()));
            }
        }
        .map_err(|err| match err {
            CouncilError::PolicyViolation(_) => BridgeError::Forbidden(err.to_string()),
            CouncilError::NoAvailableSeats => BridgeError::ServiceUnavailable(err.to_string()),
            _ => BridgeError::Internal(format!("council deliberation failed: {err}")),
        })
    }
}

fn configured_live_seats(config: &wingwalk_core::config::CouncilConfig) -> Vec<SeatSpec> {
    use wingwalk_core::config::CliAdapterKind as Kind;
    config
        .seats
        .iter()
        .filter(|s| s.enabled)
        .filter_map(|seat| {
            let adapter = match &seat.adapter {
                Kind::Claude => CliAdapter::Claude,
                Kind::Codex => CliAdapter::Codex,
                Kind::Gemini => CliAdapter::Gemini,
                Kind::Agy => CliAdapter::Agy,
                Kind::Muse => CliAdapter::Muse,
                Kind::ZCode => CliAdapter::ZCode,
                Kind::Grok => CliAdapter::Grok,
                Kind::OpenCode => CliAdapter::OpenCode,
                // Workspace TOML must not choose arbitrary executables from disk.
                Kind::Custom(_) => return None,
            };
            Some(SeatSpec {
                id: seat.id.clone(),
                vendor: seat
                    .vendor
                    .clone()
                    .unwrap_or_else(|| adapter.label().to_owned()),
                adapter,
                model: seat.model.clone(),
                detected_model: None,
                effort: None,
                timeout_secs: seat.timeout_secs.unwrap_or(90),
                enabled: true,
            })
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
    status: String,
    kind: String,
    surface_kind: SurfaceKind,
    label: String,
    target: Option<String>,
    warning: Option<String>,
}

impl Default for ActiveSurfaceState {
    fn default() -> Self {
        Self {
            status: "disconnected".to_owned(),
            kind: "none".to_owned(),
            surface_kind: SurfaceKind::LocalDesktop,
            label: "Idle".to_owned(),
            target: None,
            warning: None,
        }
    }
}

/// Captured summary of the last stopped Watch Me session for attachment to `/api/explain`.
#[derive(Clone, Debug)]
struct LastWatchSummary {
    session_id: String,
    digest: String,
    duration_ms: u64,
    event_count: usize,
    anomaly_summary: Vec<String>,
}

/// Prepared voice transcription request extracted on-actor from `media_store` and executed
/// off-actor in `spawn_blocking` (raw filesystem paths are never accepted over HTTP).
struct PreparedTranscribeInput {
    media_id: String,
    bytes: Vec<u8>,
    locale: String,
}

/// Prepared deploy command extracted on-actor and executed off-actor inside OS confinement.
struct PreparedDeploy {
    profile_name: String,
    workspace_root: PathBuf,
    tree_oid: String,
    operation_id: String,
    journal_dir: PathBuf,
    _active: crate::deploy::ActiveDeployment,
    patch: Option<(String, Vec<String>)>,
    checks: Vec<Vec<String>>,
    argv: Vec<String>,
}

/// Prepared staging lease + validated edits executed off-actor in `spawn_blocking`.
struct PreparedStageRepair {
    cid: CanonicalProblemId,
    lease: StagingLease,
    profile_epoch: u64,
    patch: Option<(PatchRequest, watch::Receiver<bool>)>,
    edits: Vec<(PathBuf, Option<String>)>,
    headline: Option<String>,
    summary: Option<String>,
}

/// Prepared deliberation context returned by `BeginExplain` so `DeliberationEngine::explain`
/// executes concurrently without blocking the single-owner [`StudioActor`] loop.
struct PreparedExplain {
    cid: CanonicalProblemId,
    generation: RunGeneration,
    profile_epoch: u64,
    cancel_rx: watch::Receiver<bool>,
    workspace_root: PathBuf,
    request: ExplainRequest,
    media_sandbox: Option<EphemeralSandbox>,
    idle_warn_secs: u64,
    heartbeat_secs: u64,
}

fn detect_installed_clis() -> Vec<String> {
    let real_home = wingwalk_sandbox::home_dir();
    [
        "claude",
        "codex",
        "gemini",
        "agy-guard",
        "muse",
        "zcode",
        "grok",
        "opencode",
    ]
    .into_iter()
    .filter(|name| find_executable(name, real_home.as_deref()).is_some())
    .map(str::to_owned)
    .collect()
}

fn collect_initial_allowed_workspaces(profile: &ProjectProfile) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut push_canon = |p: &Path| {
        let canon = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        if !out.contains(&canon) {
            out.push(canon);
        }
    };
    push_canon(&profile.workspace_root);
    for site in &profile.config.sites {
        if !site.workspace.as_os_str().is_empty() {
            let candidate = if site.workspace.is_absolute() {
                site.workspace.clone()
            } else {
                profile.workspace_root.join(&site.workspace)
            };
            if candidate.is_dir() {
                push_canon(&candidate);
            }
        }
    }
    out
}

/// Single-owner Studio state machine owning the active project's [`WorkspaceActor`],
/// live [`WatchCausalGraph`], zero-copy [`FrameSlot`], out-of-process [`SupervisedChild`]
/// helper browser, and optional [`SshMuxTransport`].
pub struct StudioActor {
    widget_origins: Arc<std::collections::BTreeSet<String>>,
    profile: ProjectProfile,
    allowed_workspaces: Vec<PathBuf>,
    workspace: WorkspaceActor,
    canonicalizer: HybridProblemCanonicalizer,
    clock: Arc<dyn Clock>,
    council_mode: CouncilRunMode,
    council_warning: Option<String>,
    active_tab: StudioTab,
    theme: ThemeKind,
    safety: SafetyChromeState,
    watch_sensors: WatchSensorState,
    watch_graph: Option<WatchCausalGraph>,
    watch_session_id: Option<String>,
    watch_clock: Option<SessionClock>,
    last_watch_anomalies: Vec<Value>,
    last_watch_summary: Option<LastWatchSummary>,
    frame_slot: Arc<FrameSlot>,
    encoded_frame: Arc<Mutex<Option<SurfaceFrameResponse>>>,
    encoded_at: Arc<AtomicU64>,
    png_cache: Arc<Mutex<Option<(u64, SurfaceFrameResponse)>>>,
    surface_generation: Arc<AtomicU64>,
    global_frame_seq: Arc<AtomicU64>,
    active_surface: ActiveSurfaceState,
    helper_browser: Option<SupervisedChild>,
    ssh_transport: Option<SshMuxTransport>,
    device_surface: Option<DeviceSurface>,
    detected_clis: Vec<String>,
    media_store: BTreeMap<String, StoredMediaItem>,
    media_order: VecDeque<String>,
    media_total_bytes: usize,
    session_captures: BTreeMap<String, Value>,
    diagnoses: BTreeMap<String, Diagnosis>,
    session_media: BTreeMap<String, Vec<String>>,
    watch_owner: Option<String>,
    watch_lease: Option<capture::Lease>,
    surface_lease: Option<capture::Lease>,
    watch_delivery: capture::WatchDelivery,
    last_discard: Option<(String, String)>,
    watch_media: std::collections::BTreeSet<String>,
    watch_sessions: std::collections::BTreeSet<String>,
    profile_switch_count: u64,
    verifying: BTreeMap<String, RunGeneration>,
    deploy_active: Arc<std::sync::atomic::AtomicBool>,
    jobs: jobs::Registry,
    job_dir: PathBuf,
}

impl StudioActor {
    /// Initializes a [`StudioActor`] in [`CouncilRunMode::Sim`] for `initial_profile`.
    pub fn new(initial_profile: ProjectProfile, clock: Arc<dyn Clock>) -> Result<Self> {
        Self::with_council_mode(initial_profile, clock, CouncilRunMode::Sim)
    }

    /// Initializes a [`StudioActor`] with an explicit [`CouncilRunMode`], failing closed if
    /// `<workspace>/wingwalk.toml` failed strict validation (`profile.config_error`).
    pub fn with_council_mode(
        initial_profile: ProjectProfile,
        clock: Arc<dyn Clock>,
        council_mode: CouncilRunMode,
    ) -> Result<Self> {
        if let Some(err) = initial_profile.config_error.as_deref() {
            return Err(StudioError::InvalidProfile(err.to_owned()));
        }
        let allowed_workspaces = collect_initial_allowed_workspaces(&initial_profile);
        let policy = repair_policy_from_profile(&initial_profile)?;
        let workspace = WorkspaceActor::new(policy, &initial_profile.journal_dir, clock.clone())?;
        let job_dir = jobs::Registry::open(&initial_profile.journal_dir)?;
        jobs::Registry::reconcile(&job_dir, workspace.journal())?;
        let mut safety = initial_profile.safety_chrome();
        if council_mode == CouncilRunMode::Sim {
            safety.execution_mode = ExecutionMode::Sim;
        }
        let ssh_transport = build_ssh_transport_for_profile(&initial_profile);
        let frame_slot = Arc::new(FrameSlot::new(format!("studio:{}", initial_profile.id)));
        let detected_clis = detect_installed_clis();

        Ok(Self {
            widget_origins: initial_profile.widget_origins(),
            profile: initial_profile,
            allowed_workspaces,
            workspace,
            canonicalizer: HybridProblemCanonicalizer::new(),
            clock,
            council_mode,
            council_warning: None,
            active_tab: StudioTab::Cockpit,
            theme: ThemeKind::Dark,
            safety,
            watch_sensors: WatchSensorState::default(),
            watch_graph: None,
            watch_session_id: None,
            watch_clock: None,
            last_watch_anomalies: Vec::new(),
            last_watch_summary: None,
            frame_slot,
            encoded_frame: Arc::new(Mutex::new(None)),
            encoded_at: Arc::default(),
            png_cache: Arc::new(Mutex::new(None)),
            surface_generation: Arc::new(AtomicU64::new(1)),
            global_frame_seq: Arc::new(AtomicU64::new(0)),
            active_surface: ActiveSurfaceState::default(),
            helper_browser: None,
            ssh_transport,
            device_surface: None,
            detected_clis,
            media_store: BTreeMap::new(),
            media_order: VecDeque::new(),
            media_total_bytes: 0,
            session_captures: BTreeMap::new(),
            diagnoses: BTreeMap::new(),
            session_media: BTreeMap::new(),
            watch_owner: None,
            watch_lease: None,
            surface_lease: None,
            watch_delivery: Default::default(),
            last_discard: None,
            watch_sessions: Default::default(),
            watch_media: Default::default(),
            profile_switch_count: 0,
            verifying: BTreeMap::new(),
            deploy_active: Arc::default(),
            jobs: jobs::Registry::default(),
            job_dir,
        })
    }

    /// Registers additional pre-approved workspace directories permitted for `POST /api/studio/profile`.
    #[must_use]
    pub fn with_allowed_workspaces<I, P>(mut self, dirs: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: AsRef<Path>,
    {
        for d in dirs {
            self.allow_workspace(d);
        }
        self
    }

    /// Adds a workspace directory to the `POST /api/studio/profile` allowlist.
    pub fn allow_workspace(&mut self, dir: impl AsRef<Path>) {
        let p = dir.as_ref();
        let canon = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        if !self.allowed_workspaces.contains(&canon) {
            self.allowed_workspaces.push(canon);
        }
    }

    fn current_watch_sensors(&self) -> WatchSensorState {
        let mut ws = self.watch_sensors.clone();
        if ws.watch_live
            && let Some(ref sc) = self.watch_clock
        {
            ws.elapsed_secs = (sc.elapsed_ms() / 1000).min(u64::from(u32::MAX)) as u32;
        }
        ws
    }

    fn active_sessions_filtered(&self) -> Vec<SessionSnapshot> {
        self.workspace.all_sessions()
    }

    fn forget_media(&mut self, id: &str) {
        self.watch_media.remove(id);
        if let Some(item) = self.media_store.remove(id) {
            self.media_total_bytes = self.media_total_bytes.saturating_sub(item.bytes.len());
        }
        self.media_order.retain(|k| k != id);
        self.session_captures
            .retain(|_, cap| cap["mediaId"].as_str() != Some(id));
        self.session_media.retain(|_, ids| {
            ids.retain(|i| i != id);
            !ids.is_empty()
        });
    }

    fn clear_media(&mut self) {
        self.media_store.clear();
        self.media_order.clear();
        self.media_total_bytes = 0;
        self.session_captures.clear();
        self.session_media.clear();
        self.watch_media.clear();
        self.watch_sessions.clear();
    }

    fn insert_media_bounded(&mut self, id: String, item: StoredMediaItem) {
        let item_len = item.bytes.len();
        if let Some(prev) = self.media_store.remove(&id) {
            self.media_total_bytes = self.media_total_bytes.saturating_sub(prev.bytes.len());
            self.media_order.retain(|k| k != &id);
        }
        while self.media_total_bytes.saturating_add(item_len) > MAX_MEDIA_STORE_BYTES
            || self.media_store.len() >= 256
        {
            let Some(oldest_id) = self.media_order.pop_front() else {
                break;
            };
            self.forget_media(&oldest_id);
        }
        self.media_total_bytes = self.media_total_bytes.saturating_add(item_len);
        self.media_order.push_back(id.clone());
        self.media_store.insert(id, item);
    }

    /// Returns a lock-free immutable [`StudioSnapshot`] for UI rendering.
    #[must_use]
    pub fn snapshot(&self) -> StudioSnapshot {
        StudioSnapshot {
            widget_origins: self.widget_origins.clone(),
            active_profile_id: self.profile.id.clone(),
            active_profile_name: self.profile.name.clone(),
            active_tab: self.active_tab,
            theme: self.theme,
            safety: self.safety.clone(),
            watch_sensors: self.current_watch_sensors(),
            frame_telemetry: self.frame_slot.telemetry(),
            sessions: self.active_sessions_filtered(),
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
        self.watch_session_id = None;
        self.watch_owner = None;
        self.watch_lease = None;
        self.watch_delivery = Default::default();
        self.last_discard = None;
        self.watch_clock = None;
        self.watch_sensors = WatchSensorState::default();
        self.disconnect_surface_internal();
    }

    fn disconnect_surface_internal(&mut self) {
        // Advance generation fence FIRST so any dying prior browser reader drops late frames.
        self.surface_generation.fetch_add(1, Ordering::AcqRel);
        self.surface_lease = None;
        self.helper_browser = None;
        self.device_surface = None;
        self.frame_slot.clear();
        self.encoded_at.store(0, Ordering::Release);
        *self.encoded_frame.lock().unwrap_or_else(|e| e.into_inner()) = None;
        *self.png_cache.lock().unwrap_or_else(|e| e.into_inner()) = None;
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
        let has_slot_frame = self.frame_slot.latest_ref().is_some()
            && wingwalk_core::now_ms().saturating_sub(telemetry.last_frame_ms) < 5_000;
        if let Some(ref dev) = self.device_surface {
            let dev_stats = dev.stats();
            if dev_stats.seq > telemetry.seq {
                telemetry = dev_stats;
            }
        }
        let has_encoded = {
            let guard = self.encoded_frame.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref enc) = *guard
                && frame_fresh(&self.encoded_at)
            {
                if enc.seq >= telemetry.seq {
                    telemetry.seq = enc.seq;
                    telemetry.width = enc.width;
                    telemetry.height = enc.height;
                }
                true
            } else {
                false
            }
        };
        let has_live_frames = has_slot_frame || has_encoded;
        let (effective_connected, effective_status) = if self.active_surface.kind == "none" {
            (false, "disconnected")
        } else if self.active_surface.status == "error" || self.active_surface.status == "degraded"
        {
            (false, self.active_surface.status.as_str())
        } else if has_live_frames {
            (true, "live")
        } else if self.active_surface.status == "connecting"
            && self.encoded_at.load(Ordering::Acquire) != 0
        {
            (false, "stalled")
        } else {
            (false, self.active_surface.status.as_str())
        };
        json!({
            "connected": effective_connected,
            "status": effective_status,
            "kind": self.active_surface.kind,
            "surfaceKind": self.active_surface.surface_kind.as_str(),
            "label": self.active_surface.label,
            "target": self.active_surface.target,
            "helperRunning": self.helper_browser.is_some() && self.encoded_at.load(Ordering::Acquire)!=u64::MAX,
            "warning": self.active_surface.warning,
            "frameTelemetry": {
                "connected": has_live_frames || (effective_connected && telemetry.connected),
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
    /// 1. Validates the incoming profile (`config_error` fails closed).
    /// 2. Stops live mic, Watch Me, and out-of-process helper browser immediately.
    /// 3. Rebuilds [`WorkspaceActor`] and [`SafetyChromeState`] for the new profile and clears
    ///    all profile-scoped caches (`media_store`, `session_captures`, `diagnoses`, watch digests).
    pub fn switch_profile(&mut self, next: ProjectProfile) -> Result<StudioSnapshot> {
        if let Some(err) = next.config_error.as_deref() {
            return Err(StudioError::InvalidProfile(err.to_owned()));
        }
        if self.jobs.busy() {
            return Err(StudioError::InvalidProfile(
                "finish or cancel active jobs before switching".into(),
            ));
        }
        if self.deploy_active.load(Ordering::Acquire) {
            return Err(StudioError::InvalidProfile("deploy still running".into()));
        }
        if next.config.webauthn != self.profile.config.webauthn
            || next
                .config
                .webauthn
                .trust_anchors_pem_path
                .as_ref()
                .is_some_and(|path| {
                    next.workspace_root.join(path) != self.profile.workspace_root.join(path)
                })
            || next.config.bridge != self.profile.config.bridge
            || next.config.council != self.profile.config.council
        {
            return Err(StudioError::InvalidProfile(
                "restart Studio to change bridge, authentication or council policy".into(),
            ));
        }
        let policy = repair_policy_from_profile(&next)?;
        let next_workspace = WorkspaceActor::new(policy, &next.journal_dir, self.clock.clone())?;
        let job_dir = jobs::Registry::open(&next.journal_dir)?;
        jobs::Registry::reconcile(&job_dir, next_workspace.journal())?;
        let mut next_safety = next.safety_chrome();
        if self.council_mode == CouncilRunMode::Sim {
            next_safety.execution_mode = ExecutionMode::Sim;
        }
        let next_ssh = build_ssh_transport_for_profile(&next);

        self.stop_all_sensors();
        self.allow_workspace(&next.workspace_root);
        self.verifying.clear();
        self.job_dir = job_dir;
        self.widget_origins = next.widget_origins();
        self.profile = next;
        self.workspace = next_workspace;
        self.safety = next_safety;
        self.ssh_transport = next_ssh;
        self.clear_media();
        self.diagnoses.clear();
        self.last_watch_anomalies.clear();
        self.last_watch_summary = None;
        self.profile_switch_count = self.profile_switch_count.saturating_add(1);
        Ok(self.snapshot())
    }

    /// Starts Watch. Only a recording producer can subsequently report microphone activity.
    pub fn start_watch(&mut self, _enable_mic: bool) -> Result<String> {
        if self.watch_graph.is_some() {
            return Err(StudioError::InvalidProfile("watch already running".into()));
        }
        let session_id = format!("watch-{}-{}", self.clock.now_ms(), random_hex(4));
        let sc = SessionClock::start(self.clock.clone());
        let graph = WatchCausalGraph::new(
            &session_id,
            self.safety.surface_kind,
            &self.profile.name,
            sc.clone(),
        )?;
        self.watch_graph = Some(graph);
        self.watch_session_id = Some(session_id.clone());
        self.watch_media.clear();
        self.watch_sessions.clear();
        self.watch_clock = Some(sc);
        self.last_watch_anomalies.clear();
        self.last_watch_summary = None;
        self.watch_sensors.watch_live = true;
        self.watch_sensors.mic_live = false;
        self.watch_sensors.mic_muted = false;
        self.watch_sensors.elapsed_secs = 0;
        self.watch_sensors.frames_captured = 0;
        Ok(session_id)
    }

    /// Records a [`WatchEventKind`] into the active [`WatchCausalGraph`].
    pub fn record_watch_event(&mut self, kind: WatchEventKind) -> Option<u64> {
        let graph = self.watch_graph.as_mut()?;
        let seq = graph.record_now(kind);
        if let Some(ref sc) = self.watch_clock {
            self.watch_sensors.elapsed_secs =
                (sc.elapsed_ms() / 1000).min(u64::from(u32::MAX)) as u32;
        }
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
        if !["elementId", "selector", "errorSignature"]
            .iter()
            .any(|key| {
                body.get(key)
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty())
            })
        {
            return Ok(CanonicalProblemId::parse(&format!(
                "studio:{}",
                random_hex(16)
            ))?);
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
                .or_else(|| body.get("selector"))
                .or_else(|| body.get("errorSignature"))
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
            "configError": self.profile.config_error,
            "activeTab": snap.active_tab,
            "theme": format!("{:?}", snap.theme).to_ascii_lowercase(),
            "mode": self.council_mode.as_str(),
            "councilWarning": self.council_warning,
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

fn repair_policy_from_profile(profile: &ProjectProfile) -> Result<RepairPolicy> {
    if !profile.config.repair.isolated_worktree || !profile.config.repair.require_diff_approval {
        return Err(StudioError::InvalidProfile(
            "Studio requires isolated_worktree and require_diff_approval".into(),
        ));
    }
    let mut policy = RepairPolicy::new(&profile.workspace_root);
    if !profile.config.repair.allowed_extensions.is_empty() {
        policy.allowed_extensions = profile.config.repair.allowed_extensions.clone();
    }
    policy.isolated_worktree = profile.config.repair.isolated_worktree;
    // Studio always runs configured checks off the actor, after the human approves.
    policy.auto_test_in_worktree = false;
    policy.allowed_signers_path = profile
        .config
        .repair
        .allowed_signers_path
        .as_ref()
        .map(|p| profile.workspace_root.join(p));
    policy.relaunch_cmd = profile.config.repair.relaunch_cmd.clone();
    policy.require_diff_approval = profile.config.repair.require_diff_approval;
    policy.require_signed_head = profile.config.repair.require_signed_head;
    policy.verify_cmd = profile.config.repair.verify_cmd.clone();
    policy.build_cmd = profile.config.repair.build_cmd.clone();
    policy.deploy_cmd = profile.config.repair.deploy_cmd.clone();
    Ok(policy)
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
    BeginJob {
        ctx: RequestContext,
        kind: Kind,
        id: String,
        reply: oneshot::Sender<wingwalk_bridge::Result<Arc<Job>>>,
    },
    QueryJobs {
        ctx: RequestContext,
        body: Value,
        cancel: bool,
        reply: oneshot::Sender<wingwalk_bridge::Result<Value>>,
    },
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
        owner: String,
        mutations_enabled: bool,
        reply: oneshot::Sender<Value>,
    },
    BridgeSwitchProfile {
        body: Value,
        mutations_enabled: bool,
        reply: oneshot::Sender<std::result::Result<Value, BridgeError>>,
    },
    BridgeWatchStart {
        session: CaptureSession,
        body: Value,
        reply: oneshot::Sender<std::result::Result<Value, BridgeError>>,
    },
    BridgeWatchEvent {
        owner: String,
        body: Value,
        reply: oneshot::Sender<std::result::Result<Value, BridgeError>>,
    },
    BridgeWatchStop {
        owner: String,
        body: Value,
        reply: oneshot::Sender<std::result::Result<Value, BridgeError>>,
    },
    BridgeWatchPanicDiscard {
        owner: String,
        body: Value,
        reply: oneshot::Sender<std::result::Result<Value, BridgeError>>,
    },
    UndoHistory {
        body: Value,
        reply: oneshot::Sender<wingwalk_bridge::Result<Value>>,
    },
    UndoContext {
        body: Value,
        reply: oneshot::Sender<wingwalk_bridge::Result<ChallengeWysiwysContext>>,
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
        reply: oneshot::Sender<std::result::Result<Value, BridgeError>>,
    },
    BridgeBeginExplain {
        owner: String,
        body: Value,
        reply: oneshot::Sender<std::result::Result<PreparedExplain, BridgeError>>,
    },
    AllowWorkspace {
        dir: PathBuf,
        reply: oneshot::Sender<()>,
    },
    BridgeFinishExplain {
        cid: CanonicalProblemId,
        generation: RunGeneration,
        profile_epoch: u64,
        diagnosis: Box<Diagnosis>,
        trace_id: String,
        reply: oneshot::Sender<std::result::Result<Value, BridgeError>>,
    },
    BridgeFailExplain {
        cid: CanonicalProblemId,
        generation: RunGeneration,
        profile_epoch: u64,
        error: String,
        reply: oneshot::Sender<()>,
    },
    BridgePrepareStageRepair {
        body: Value,
        reply: oneshot::Sender<std::result::Result<PreparedStageRepair, BridgeError>>,
    },
    BridgeFinalizeStageRepair {
        profile_epoch: u64,
        cid: CanonicalProblemId,
        generation: RunGeneration,
        headline: Option<String>,
        summary: Option<String>,
        reply: oneshot::Sender<std::result::Result<Value, BridgeError>>,
    },
    BridgeAbortStageRepair {
        profile_epoch: u64,
        cid: CanonicalProblemId,
        lease: StagingLease,
        reply: oneshot::Sender<()>,
    },
    BridgeApproveRepair {
        tracked: Arc<Job>,
        body: Value,
        gate_receipt: Option<GateApprovalReceipt>,
        reply: oneshot::Sender<std::result::Result<Value, BridgeError>>,
    },
    BridgeFinishVerification {
        tracked: Arc<Job>,
        body: Value,
        gate_receipt: Option<GateApprovalReceipt>,
        profile_epoch: u64,
        cid: CanonicalProblemId,
        generation: RunGeneration,
        result: Box<wingwalk_repair::Result<wingwalk_repair::VerificationResult>>,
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
    BridgePrepareDeploy {
        gate_receipt: Option<GateApprovalReceipt>,
        body: Value,
        reply: oneshot::Sender<std::result::Result<PreparedDeploy, BridgeError>>,
    },
    BridgeStoreMedia {
        owner: String,
        mime_type: String,
        filename: Option<String>,
        bytes: Vec<u8>,
        reply: oneshot::Sender<MediaUploadResult>,
    },
    BridgeStoreCapture {
        owner: String,
        surface_generation: u64,
        canonical_id: Option<String>,
        filename: String,
        png_bytes: Vec<u8>,
        result_meta: Value,
        reply: oneshot::Sender<std::result::Result<Value, BridgeError>>,
    },
    BridgeChallengeContext {
        intent: ActionIntent,
        canonical_id: Option<String>,
        reply: oneshot::Sender<ChallengeWysiwysContext>,
    },
    BridgeConnectSurface {
        session: CaptureSession,
        body: Value,
        reply: oneshot::Sender<std::result::Result<Value, BridgeError>>,
    },
    BridgeDisconnectSurface {
        owner: String,
        reply: oneshot::Sender<std::result::Result<Value, BridgeError>>,
    },
    BridgeTouchSurface {
        owner: String,
        reply: oneshot::Sender<std::result::Result<Option<u64>, BridgeError>>,
    },
    BridgeReleaseCapture {
        owner: String,
        reply: oneshot::Sender<()>,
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
    encoded_at: Arc<AtomicU64>,
    png_cache: Arc<Mutex<Option<(u64, SurfaceFrameResponse)>>>,
    surface_generation: Arc<AtomicU64>,
    council: Arc<StudioCouncilEngine>,
    effective_mode: CouncilRunMode,
    council_warning: Option<String>,
}

impl StudioActorHandle {
    /// Spawns `actor` onto `handle` without touching or entering the caller's thread runtime.
    #[must_use]
    pub fn spawn(mut actor: StudioActor, handle: &tokio::runtime::Handle) -> Self {
        let (council_engine, effective_mode, council_warning) =
            StudioCouncilEngine::new(actor.council_mode, actor.clock.clone(), &actor.profile);
        actor.council_mode = effective_mode;
        actor.council_warning = council_warning.clone();
        if effective_mode == CouncilRunMode::Sim {
            actor.safety.execution_mode = ExecutionMode::Sim;
        }
        let council = Arc::new(council_engine);

        let initial_snap = actor.snapshot();
        let frame_slot = actor.frame_slot();
        let encoded_frame = Arc::clone(&actor.encoded_frame);
        let encoded_at = actor.encoded_at.clone();
        let surface_generation = actor.surface_generation.clone();
        let png_cache = Arc::clone(&actor.png_cache);
        let (snapshot_tx, snapshot_rx) = watch::channel(initial_snap);
        let (tx, mut rx) = mpsc::channel::<StudioCmd>(256);

        let completion_tx = tx.downgrade();
        handle.spawn(async move {
            loop {
                // Check deadlines even on a quiet server or under continuous
                // command load. Only the owning producer can renew a lease.
                let cmd = tokio::select! {
                    cmd = rx.recv()=>cmd,
                    _ = tokio::time::sleep(Duration::from_millis(500)), if actor.watch_lease.is_some() || actor.surface_lease.is_some() => {
                        if actor.expire_captures(){let _=snapshot_tx.send(actor.snapshot());}
                        continue;
                    }
                };
                let Some(cmd)=cmd else {break};
                if actor.expire_captures(){let _=snapshot_tx.send(actor.snapshot());}
                match cmd {
                    StudioCmd::BeginJob {ctx,kind,id,reply} => {
                        let result=jobs::scope(&actor.profile,&ctx).and_then(|(owner,origin)|
                            actor.jobs.begin(&actor.job_dir,owner,origin,kind,id));
                        let _=reply.send(result);
                    }
                    StudioCmd::QueryJobs {ctx,body,cancel,reply} => {
                        let result=jobs::scope(&actor.profile,&ctx).and_then(|(owner,origin)|
                            actor.jobs.query(&actor.job_dir,&owner,&origin,&body,cancel,ctx.mutations_enabled));
                        let _=reply.send(result);
                    }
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
                        let cfg=&actor.profile.config;
                        let allowed=match ctx.page_origin.as_deref() {
                            Some(origin) => wingwalk_protocol::validate_web_origin(origin).is_ok() &&
                                (cfg.sites.iter().any(|site|site.origins.iter().any(|o|o==origin)) ||
                                 cfg.streamed_targets.iter().chain(cfg.sites.iter().filter_map(|s|s.streamed.as_ref())).any(|t|
                                    t.frame_url.strip_prefix(origin).is_some_and(|tail|tail.starts_with('/') || tail.is_empty()))),
                            None=>!ctx.caller_origin.starts_with("chrome-extension://"),
                        };
                        let _ = reply.send(json!({
                            "ok": true,
                            "profile": snap.active_profile_name,
                            "site": ctx.site.unwrap_or_else(|| snap.active_profile_id.clone()),
                            "siteAllowed": allowed,
                            "mode": actor.council_mode.as_str(),
                            "councilWarning": actor.council_warning,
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
                        owner,
                        mutations_enabled,
                        reply,
                    } => {
                        let _ = reply.send(actor.capture_state(&owner,mutations_enabled));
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
                    StudioCmd::BridgeWatchStart { session, body, reply } => {
                        let result = actor.start_owned_watch(session,&body);
                        let _ = snapshot_tx.send(actor.snapshot());
                        let _ = reply.send(result);
                    }
                    StudioCmd::BridgeWatchEvent { owner, body, reply } => {
                        let result = actor.watch_event_owned(&owner,&body);
                        let _ = snapshot_tx.send(actor.snapshot());
                        let _ = reply.send(result);
                    }
                    StudioCmd::BridgeWatchStop { owner, body, reply } => {
                        let result = actor.stop_owned_watch(&owner,&body);
                        let _ = snapshot_tx.send(actor.snapshot());
                        let _ = reply.send(result);
                    }
                    StudioCmd::BridgeWatchPanicDiscard { owner, body, reply } => {
                        let result = actor.discard_owned_watch(&owner,&body);
                        let _ = snapshot_tx.send(actor.snapshot());
                        let _ = reply.send(result);
                    }
                    StudioCmd::BridgeReleaseCapture {owner,reply}=>{
                        actor.release_capture(&owner);
                        let _=snapshot_tx.send(actor.snapshot());
                        let _=reply.send(());
                    }
                    StudioCmd::UndoHistory {body,reply} => {
                        let _ = reply.send(undo::page(&actor,&body));
                    }
                    StudioCmd::UndoContext {body,reply} => {
                        let _ = reply.send(undo::selection(&actor,&body).map(|(_,ctx)| ctx));
                    }
                    StudioCmd::BridgeListSessions { reply } => {
                        let sessions: Vec<Value> = actor
                            .active_sessions_filtered()
                            .into_iter()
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
                        let snap=CanonicalProblemId::parse(&canonical_id).ok().and_then(|cid|actor.workspace.session_snapshot(&cid));
                        let diag = actor.diagnoses.get(&canonical_id);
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
                        let res=CanonicalProblemId::parse(&canonical_id).map_err(|e|BridgeError::BadRequest(e.to_string())).and_then(|cid|{
                            actor.workspace.cancel_session(&cid).map_err(|e|BridgeError::Internal(e.to_string()))?;
                            actor.diagnoses.remove(&canonical_id);
                            actor.watch_sessions.remove(&canonical_id);
                            if let Some(cap)=actor.session_captures.remove(&canonical_id) && let Some(id)=cap["mediaId"].as_str(){ actor.forget_media(id); }
                            for id in actor.session_media.remove(&canonical_id).unwrap_or_default() {actor.forget_media(&id);}
                            Ok(json!({"deleted":true,"canonicalId":canonical_id,"backupsRetained":true}))
                        });
                        let _=snapshot_tx.send(actor.snapshot());
                        let _=reply.send(res);
                    }
                    StudioCmd::AllowWorkspace { dir, reply } => {
                        actor.allow_workspace(dir);
                        let _ = reply.send(());
                    }
                    StudioCmd::BridgeBeginExplain { owner, body, reply } => {
                        if body.get("watchId").is_some() && actor.watch_owner.as_ref()!=Some(&owner){let _=reply.send(Err(BridgeError::Forbidden("different watch owner".into())));continue;}
                        let res = prepare_bridge_explain(&mut actor, &body);
                        let _ = snapshot_tx.send(actor.snapshot());
                        let _ = reply.send(res);
                    }
                    StudioCmd::BridgeFinishExplain {
                        cid,
                        generation,
                        profile_epoch,
                        diagnosis,
                        trace_id,
                        reply,
                    } => {
                        // Fence against cross-profile or superseded-generation ABA writes!
                        if actor.profile_switch_count != profile_epoch {
                            let _ = reply.send(Err(BridgeError::BadRequest(
                                "profile switched during deliberation; stale result discarded"
                                    .into(),
                            )));
                            continue;
                        }
                        if let Err(err) = actor.workspace.complete_explain(
                            &cid,
                            generation,
                            diagnosis.headline.clone(),
                            diagnosis.what_happened.clone(),
                            diagnosis.murderboard_blocked,
                            diagnosis.murderboard_objections.clone(),
                        ) {
                            let _ = reply.send(Err(BridgeError::BadRequest(format!(
                                "stale deliberation discarded: {err}"
                            ))));
                            continue;
                        }
                        let questions: Vec<String> =
                            if !diagnosis.question_for_user.trim().is_empty() {
                                vec![diagnosis.question_for_user.clone()]
                            } else {
                                Vec::new()
                            };
                        actor
                            .diagnoses
                            .insert(cid.as_str().to_owned(), (*diagnosis).clone());
                        let _ = snapshot_tx.send(actor.snapshot());
                        let _ = reply.send(Ok(json!({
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
                        })));
                    }
                    StudioCmd::BridgeFailExplain {
                        cid,
                        generation,
                        profile_epoch,
                        error,
                        reply,
                    } => {
                        if actor.profile_switch_count == profile_epoch {
                            let _ = actor.workspace.fail_explain(&cid, generation, error);
                            let _ = snapshot_tx.send(actor.snapshot());
                        }
                        let _ = reply.send(());
                    }
                    StudioCmd::BridgePrepareStageRepair { body, reply } => {
                        let res = prepare_bridge_stage_repair(&mut actor, &body);
                        let _ = snapshot_tx.send(actor.snapshot());
                        let _ = reply.send(res);
                    }
                    StudioCmd::BridgeFinalizeStageRepair {
                        profile_epoch,
                        cid,
                        generation,
                        headline,
                        summary,
                        reply,
                    } => {
                        if actor.profile_switch_count!=profile_epoch { let _=reply.send(Err(BridgeError::Forbidden("project changed during staging".into()))); continue; }
                        let res = finalize_bridge_stage_repair(
                            &mut actor, &cid, generation, headline, summary,
                        );
                        let _ = snapshot_tx.send(actor.snapshot());
                        let _ = reply.send(res);
                    }
                    StudioCmd::BridgeAbortStageRepair { cid, lease, profile_epoch, reply } => {
                        if actor.profile_switch_count!=profile_epoch {let _=reply.send(()); continue;}
                        let _ = actor.workspace.reject_repair(
                            &cid,
                            lease.generation,
                            "staging aborted",
                        );
                        let _ = snapshot_tx.send(actor.snapshot());
                        let _ = reply.send(());
                    }
                    StudioCmd::BridgeApproveRepair {
                        tracked,
                        body,
                        gate_receipt,
                        reply,
                    } => {
                        let (cid,generation,sha)=match validated_approval(&actor,&body,gate_receipt.as_ref()){
                            Ok(values)=>values, Err(e)=>{let _=reply.send(Err(e));continue;}
                        };
                        if actor.verifying.contains_key(cid.as_str()) {
                            let _=reply.send(Err(BridgeError::BadRequest("verification already active".into())));continue;
                        }
                        match actor.workspace.prepare_verification(&cid,generation,&sha) {
                            Ok(Some(job))=>{
                                actor.verifying.insert(cid.as_str().to_owned(),generation);
                                let tx=completion_tx.clone();
                                let profile_epoch=actor.profile_switch_count;
                                tokio::spawn(async move {
                                    let result=Box::new(tokio::select! {
                                        biased;
                                        _=tracked.cancelled()=>Err(wingwalk_repair::RepairError::Canceled),
                                        value=job.run()=>value,
                                    });
                                    if let Some(tx)=tx.upgrade(){
                                        let _=tx.send(StudioCmd::BridgeFinishVerification{tracked,body,gate_receipt,profile_epoch,cid,generation,result,reply}).await;
                                    }
                                });
                                continue;
                            }
                            Err(e)=>{let _=reply.send(Err(BridgeError::BadRequest(e.to_string()))); continue;}
                            Ok(None)=>()
                        }
                        let res = handle_bridge_approve_repair(&mut actor, &body, gate_receipt, &tracked);
                        let _=snapshot_tx.send(actor.snapshot());
                        let _=reply.send(res);
                    }
                    StudioCmd::BridgeFinishVerification{tracked,body,gate_receipt,profile_epoch,cid,generation,result,reply}=>{
                        if actor.profile_switch_count!=profile_epoch || actor.verifying.get(cid.as_str())!=Some(&generation) {
                            let _=reply.send(Err(BridgeError::Forbidden("stale verification".into())));continue;
                        }
                        actor.verifying.remove(cid.as_str());
                        let res=(*result).and_then(|v|actor.workspace.record_verification(v))
                            .map_err(|e|BridgeError::BadRequest(e.to_string()))
                            .and_then(|_|handle_bridge_approve_repair(&mut actor,&body,gate_receipt,&tracked));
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
                    StudioCmd::BridgePrepareDeploy { body, gate_receipt, reply } => {
                        let res = prepare_bridge_deploy(&actor, &body,gate_receipt.as_ref());
                        let _ = reply.send(res);
                    }
                    StudioCmd::BridgeStoreMedia {
                        owner,
                        mime_type,
                        filename,
                        bytes,
                        reply,
                    } => {
                        let id = format!("media-{}", random_hex(8));
                        if actor.watch_owner.as_ref()==Some(&owner) && (actor.watch_session_id.is_some() || mime_type.eq_ignore_ascii_case("audio/wav")){actor.watch_media.insert(id.clone());}
                        let meta = MediaUploadResult {
                            media_ref_id: id.clone(),
                            sha256: sha256_hex(&bytes),
                            bytes: bytes.len(),
                            mime_type,
                        };
                        actor.insert_media_bounded(
                            id,
                            StoredMediaItem {
                                meta: meta.clone(),
                                filename,
                                bytes,
                            },
                        );
                        let _ = reply.send(meta);
                    }
                    StudioCmd::BridgeStoreCapture {
                        owner,
                        surface_generation,
                        canonical_id,
                        filename,
                        png_bytes,
                        mut result_meta,
                        reply,
                    } => {
                        if surface_generation!=actor.surface_generation.load(Ordering::Acquire){
                            let _=reply.send(Err(BridgeError::ServiceUnavailable("capture source changed".into())));continue;
                        }
                        let media_id = format!("media-{}", random_hex(8));
                        if actor.watch_sensors.watch_live && actor.watch_owner.as_ref()==Some(&owner){
                            actor.watch_sensors.frames_captured=actor.watch_sensors.frames_captured.saturating_add(1);
                            actor.watch_media.insert(media_id.clone());
                        }
                        let sha256 = sha256_hex(&png_bytes);
                        let bytes_len = png_bytes.len();
                        let meta = MediaUploadResult {
                            media_ref_id: media_id.clone(),
                            sha256: sha256.clone(),
                            bytes: bytes_len,
                            mime_type: "image/png".to_owned(),
                        };
                        actor.insert_media_bounded(
                            media_id.clone(),
                            StoredMediaItem {
                                meta,
                                filename: Some(filename),
                                bytes: png_bytes,
                            },
                        );
                        if let Some(obj) = result_meta.as_object_mut() {
                            obj.insert("mediaId".into(), json!(media_id));
                            obj.insert("sha256".into(), json!(sha256));
                            obj.insert("bytes".into(), json!(bytes_len));
                        }
                        if let Some(cid_raw) = canonical_id {
                            actor.session_captures.insert(cid_raw, result_meta.clone());
                        }
                        let _ = reply.send(Ok(result_meta));
                    }
                    StudioCmd::BridgeChallengeContext {
                        intent,
                        canonical_id,
                        reply,
                    } => {
                        let ctx = build_challenge_context(&actor, intent, canonical_id);
                        let _ = reply.send(ctx);
                    }
                    StudioCmd::BridgeConnectSurface { session, body, reply } => {
                        let res = actor.connect_owned_surface(session,&body);
                        let _ = snapshot_tx.send(actor.snapshot());
                        let _ = reply.send(res);
                    }
                    StudioCmd::BridgeTouchSurface {owner,reply}=>{
                        let _=reply.send(actor.touch_surface(&owner));
                    }
                    StudioCmd::BridgeDisconnectSurface { owner, reply } => {
                        let res = actor.touch_surface(&owner).map(|_| {
                            actor.disconnect_surface_internal();
                            actor.active_surface_json()
                        });
                        let _ = snapshot_tx.send(actor.snapshot());
                        let _ = reply.send(res);
                    }
                    StudioCmd::BridgePrepareTranscribeVoice { body, reply } => {
                        let res = prepare_bridge_transcribe_voice(&actor, &body);
                        if let Ok(ref prep)=res{actor.forget_media(&prep.media_id);}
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
            encoded_at,
            surface_generation,
            png_cache,
            council,
            effective_mode,
            council_warning,
        }
    }

    /// Returns the effective council mode (`Sim` or `Live`).
    #[must_use]
    pub const fn council_mode(&self) -> CouncilRunMode {
        self.effective_mode
    }

    /// Returns any explicit warning emitted when `--live` mode could not locate AI CLI binaries.
    #[must_use]
    pub fn council_warning(&self) -> Option<&str> {
        self.council_warning.as_deref()
    }

    /// Adds a workspace directory to the `POST /api/studio/profile` allowlist.
    pub async fn allow_workspace(&self, dir: impl Into<PathBuf>) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(StudioCmd::AllowWorkspace {
                dir: dir.into(),
                reply,
            })
            .await
            .map_err(|_| StudioError::ActorClosed)?;
        rx.await.map_err(|_| StudioError::ActorClosed)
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

impl StudioBridgeService {
    // Admit the operation under the active profile before detaching from the request.
    // A lost response must neither cancel a commit nor abandon an actor lease.
    fn tracked<F, Fut>(
        &self,
        ctx: RequestContext,
        mut body: Value,
        kind: Kind,
        execute: F,
    ) -> BoxFuture<'_, wingwalk_bridge::Result<Value>>
    where
        F: FnOnce(Self, Arc<Job>, Value, RequestContext) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = wingwalk_bridge::Result<Value>> + Send + 'static,
    {
        Box::pin(async move {
            let id = jobs::operation_id(&body)?;
            body.as_object_mut()
                .ok_or_else(|| BridgeError::BadRequest("expected request object".into()))?
                .insert("operationId".into(), json!(id));
            let (reply, rx) = oneshot::channel();
            self.actor
                .tx
                .send(StudioCmd::BeginJob {
                    ctx: ctx.clone(),
                    kind,
                    id,
                    reply,
                })
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
            let tracked = rx
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))??;
            let service = self.clone();
            tokio::spawn(async move {
                let mut result = execute(service, tracked.clone(), body, ctx).await;
                tracked.finish(&mut result)?;
                result
            })
            .await
            .map_err(|_| BridgeError::Internal("job interrupted. Check job status".into()))?
        })
    }
}

impl BridgeService for StudioBridgeService {
    fn jobs<'a>(
        &'a self,
        ctx: RequestContext,
        body: Value,
        cancel: bool,
    ) -> BoxFuture<'a, wingwalk_bridge::Result<Value>> {
        Box::pin(async move {
            let (reply, rx) = oneshot::channel();
            self.actor
                .tx
                .send(StudioCmd::QueryJobs {
                    ctx,
                    body,
                    cancel,
                    reply,
                })
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
            rx.await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?
        })
    }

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

    fn release_capture<'a>(
        &'a self,
        session: CaptureSession,
    ) -> BoxFuture<'a, std::result::Result<(), BridgeError>> {
        Box::pin(async move {
            let (reply, rx) = oneshot::channel();
            self.actor
                .tx
                .send(StudioCmd::BridgeReleaseCapture {
                    owner: session.id().to_owned(),
                    reply,
                })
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
                    owner: capture::session(&ctx)?.id().to_owned(),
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
                .send(StudioCmd::BridgeWatchStart {
                    session: capture::session(&_ctx)?.clone(),
                    body,
                    reply,
                })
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
                .send(StudioCmd::BridgeWatchEvent {
                    owner: capture::session(&_ctx)?.id().to_owned(),
                    body,
                    reply,
                })
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
            rx.await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?
        })
    }

    fn watch_stop<'a>(
        &'a self,
        _ctx: RequestContext,
        body: Value,
    ) -> BoxFuture<'a, std::result::Result<Value, BridgeError>> {
        Box::pin(async move {
            let (reply, rx) = oneshot::channel();
            self.actor
                .tx
                .send(StudioCmd::BridgeWatchStop {
                    owner: capture::session(&_ctx)?.id().to_owned(),
                    body,
                    reply,
                })
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
            rx.await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?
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
                .send(StudioCmd::BridgeWatchPanicDiscard {
                    owner: capture::session(&_ctx)?.id().to_owned(),
                    body: _body,
                    reply,
                })
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
            rx.await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?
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
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?
        })
    }

    fn explain<'a>(
        &'a self,
        _ctx: RequestContext,
        body: Value,
    ) -> BoxFuture<'a, std::result::Result<Value, BridgeError>> {
        self.tracked(
            _ctx,
            body,
            Kind::Explain,
            move |service, tracked, body, _ctx| async move {
                tracked.advance("diagnosing")?;
                // Stage 1: Fast actor state prep (canonical ID + generation fence).
                let (reply, rx) = oneshot::channel();
                service
                    .actor
                    .tx
                    .send(StudioCmd::BridgeBeginExplain {
                        owner: capture::session(&_ctx)?.id().to_owned(),
                        body,
                        reply,
                    })
                    .await
                    .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
                let prep = rx
                    .await
                    .map_err(|_| BridgeError::Internal("studio actor closed".into()))??;

                // Stage 2: Execute real multi-seat DeliberationEngine off-actor!
                let ctrl = DeliberationControl {
                    allowed_artifact_roots: prep
                        .media_sandbox
                        .iter()
                        .map(|dir| dir.path().to_owned())
                        .collect(),
                    idle_warn_secs: prep.idle_warn_secs,
                    heartbeat_secs: prep.heartbeat_secs,
                    cancel_rx: tracked.combined(prep.cancel_rx),
                    workspace_root: Some(prep.workspace_root),
                    ..Default::default()
                };
                let result = service
                    .actor
                    .council
                    .explain(prep.request, ctrl)
                    .await
                    .and_then(|out| tracked.advance("finalizing").map(|()| out));
                match result {
                    Ok(output) => {
                        let (f_reply, f_rx) = oneshot::channel();
                        service
                            .actor
                            .tx
                            .send(StudioCmd::BridgeFinishExplain {
                                cid: prep.cid,
                                generation: prep.generation,
                                profile_epoch: prep.profile_epoch,
                                diagnosis: Box::new(output.diagnosis),
                                trace_id: output.trace.trace_id,
                                reply: f_reply,
                            })
                            .await
                            .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
                        f_rx.await
                            .map_err(|_| BridgeError::Internal("studio actor closed".into()))?
                    }
                    Err(bridge_err) => {
                        let err_msg = bridge_err.to_string();
                        let (f_reply, f_rx) = oneshot::channel();
                        let _ = service
                            .actor
                            .tx
                            .send(StudioCmd::BridgeFailExplain {
                                cid: prep.cid,
                                generation: prep.generation,
                                profile_epoch: prep.profile_epoch,
                                error: err_msg,
                                reply: f_reply,
                            })
                            .await;
                        let _ = f_rx.await;
                        Err(bridge_err)
                    }
                }
            },
        )
    }

    fn stage_repair<'a>(
        &'a self,
        _ctx: RequestContext,
        body: Value,
    ) -> BoxFuture<'a, std::result::Result<Value, BridgeError>> {
        self.tracked(
            _ctx,
            body,
            Kind::Stage,
            move |service, tracked, body, _ctx| async move {
                tracked.advance("staging")?;
                let (reply, rx) = oneshot::channel();
                service
                    .actor
                    .tx
                    .send(StudioCmd::BridgePrepareStageRepair { body, reply })
                    .await
                    .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
                let prep = rx
                    .await
                    .map_err(|_| BridgeError::Internal("studio actor closed".into()))??;

                let patch_root = prep.lease.patch_root.clone();
                let edits = prep.edits;
                let write_res = if let Some((request, cancel_rx)) = prep.patch {
                    match service.actor.council.as_ref() {
                        StudioCouncilEngine::Live(engine) => {
                            let ctrl = DeliberationControl {
                                workspace_root: Some(patch_root),
                                cancel_rx: tracked.combined(cancel_rx),
                                ..Default::default()
                            };
                            match engine.apply_patch_with_control(request, ctrl).await {
                                Ok(out) if out.applied => Ok(()),
                                Ok(_) => Err(BridgeError::BadRequest(
                                    "provider did not apply a patch".into(),
                                )),
                                Err(e) => Err(BridgeError::ServiceUnavailable(e.to_string())),
                            }
                        }
                        _ => Err(BridgeError::ServiceUnavailable(
                            "live repair provider unavailable".into(),
                        )),
                    }
                } else {
                    tokio::task::spawn_blocking(move || {
                        apply_staged_edits_no_symlink(&patch_root, &edits)
                    })
                    .await
                    .map_err(|e| BridgeError::Internal(format!("staging task failed: {e}")))
                    .and_then(|inner| inner)
                };

                if let Err(err) = write_res.and_then(|()| tracked.advance("finalizing")) {
                    let (a_reply, a_rx) = oneshot::channel();
                    let _ = service
                        .actor
                        .tx
                        .send(StudioCmd::BridgeAbortStageRepair {
                            profile_epoch: prep.profile_epoch,
                            cid: prep.cid,
                            lease: prep.lease,
                            reply: a_reply,
                        })
                        .await;
                    let _ = a_rx.await;
                    return Err(err);
                }

                let (f_reply, f_rx) = oneshot::channel();
                let send_res = service
                    .actor
                    .tx
                    .send(StudioCmd::BridgeFinalizeStageRepair {
                        profile_epoch: prep.profile_epoch,
                        cid: prep.cid.clone(),
                        generation: prep.lease.generation,
                        headline: prep.headline,
                        summary: prep.summary,
                        reply: f_reply,
                    })
                    .await;
                let final_res = match send_res {
                    Ok(()) => f_rx
                        .await
                        .map_err(|_| BridgeError::Internal("studio actor closed".into()))
                        .and_then(|inner| inner),
                    Err(_) => Err(BridgeError::Internal("studio actor closed".into())),
                };

                if final_res.is_err() {
                    let (a_reply, a_rx) = oneshot::channel();
                    let _ = service
                        .actor
                        .tx
                        .send(StudioCmd::BridgeAbortStageRepair {
                            profile_epoch: prep.profile_epoch,
                            cid: prep.cid,
                            lease: prep.lease,
                            reply: a_reply,
                        })
                        .await;
                    let _ = a_rx.await;
                }

                final_res
            },
        )
    }

    fn approve_repair<'a>(
        &'a self,
        _ctx: RequestContext,
        body: Value,
        gate_receipt: Option<GateApprovalReceipt>,
    ) -> BoxFuture<'a, std::result::Result<Value, BridgeError>> {
        self.tracked(
            _ctx,
            body,
            Kind::Approve,
            move |service, tracked, body, _ctx| async move {
                tracked.advance("verifying")?;
                let (reply, rx) = oneshot::channel();
                service
                    .actor
                    .tx
                    .send(StudioCmd::BridgeApproveRepair {
                        tracked,
                        body,
                        gate_receipt,
                        reply,
                    })
                    .await
                    .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
                rx.await
                    .map_err(|_| BridgeError::Internal("studio actor closed".into()))?
            },
        )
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
        self.tracked(_ctx,body,Kind::Deploy,move |service,tracked,body,_ctx| async move {
            let (reply, rx) = oneshot::channel();
            service.actor
                .tx
                .send(StudioCmd::BridgePrepareDeploy {
                    gate_receipt: gate_receipt.clone(),
                    body,
                    reply,
                })
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
            let prep = rx
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))??;

            let workspace = prep
                .workspace_root
                .canonicalize()
                .map_err(|e| BridgeError::Internal(e.to_string()))?;
            let operation = crate::deploy::Operation::new(
                &prep.journal_dir,
                &workspace,
                &prep.operation_id,
                &sha256_hex(
                    &serde_json::to_vec(&(&prep.tree_oid, &prep.patch, &prep.checks, &prep.argv))
                        .map_err(|e| BridgeError::Internal(e.to_string()))?,
                ),
            )?;
            if operation.completed()? {
                return Ok(
                    json!({"deployed":true,"offlineValidated":true,"replayed":true,"operationId":prep.operation_id,
                    "treeOid":prep.tree_oid,"networkEnabled":false,"exitCode":0,"profile":prep.profile_name}),
                );
            }
            tracked.advance("checking")?;
            let snapshot = EphemeralSandbox::new("deploy")
                .map_err(|e| BridgeError::Internal(e.to_string()))?;
            let ws_root = snapshot.path().join("tree");
            tracked.interruptible(crate::deploy::materialize(&workspace, &prep.tree_oid, &ws_root)).await?;
            if let Some((digest, paths)) = &prep.patch {
                let actual = wingwalk_repair::compute_staged_patch_digest(&ws_root, paths)
                    .map_err(|e| BridgeError::Forbidden(e.to_string()))?;
                if actual != *digest {
                    return Err(BridgeError::Forbidden(
                        "committed tree does not contain the selected repair".into(),
                    ));
                }
            }
            // Verify a separate copy. A build may write files and must never change the
            // commit that the offline deploy command sees.
            if !prep.checks.is_empty() {
                let checks = EphemeralSandbox::new("deploy-check")
                    .map_err(|e| BridgeError::Internal(e.to_string()))?;
                let check_root = checks.path().join("tree");
                tracked.interruptible(crate::deploy::materialize(&workspace, &prep.tree_oid, &check_root)).await?;
                for argv in &prep.checks {
                    let cmd = prepare_deploy_command(&workspace, &check_root, checks.path(), argv)?;
                    tracked.interruptible(run_deploy_command(cmd, None)).await?;
                }
            }
            let cmd = prepare_deploy_command(&workspace, &ws_root, snapshot.path(), &prep.argv)?;
            tracked.reserve_deployment(&operation)?;
            let (exit_code, stdout, stderr) =
                run_deploy_command(cmd, Some((&tracked, &operation))).await?;
            operation.complete()?;
            Ok(json!({
                "deployed": true,
                "offlineValidated": true,
                "operationId":prep.operation_id,
                "treeOid":prep.tree_oid,
                "networkEnabled":false,
                "exitCode": exit_code,
                "stdout": stdout,
                "stderr": stderr,
                "command": prep.argv,
                "profile": prep.profile_name,
                "uvVerified": gate_receipt.as_ref().map(|r| r.uv_verified),
                "gateKeyId": gate_receipt.map(|r| r.key_id),
            }))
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
            if bytes.len() > wingwalk_bridge::AUTH_MEDIA_MAX_BODY_BYTES {
                return Err(BridgeError::BadRequest("media upload too large".into()));
            }
            let (reply, rx) = oneshot::channel();
            self.actor
                .tx
                .send(StudioCmd::BridgeStoreMedia {
                    owner: capture::session(&_ctx)?.id().to_owned(),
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

    fn undo_history<'a>(
        &'a self,
        _ctx: RequestContext,
        body: Value,
    ) -> BoxFuture<'a, wingwalk_bridge::Result<Value>> {
        Box::pin(async move {
            let (reply, rx) = oneshot::channel();
            self.actor
                .tx
                .send(StudioCmd::UndoHistory { body, reply })
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
            rx.await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?
        })
    }

    fn undo_context<'a>(
        &'a self,
        _ctx: RequestContext,
        body: Value,
    ) -> BoxFuture<'a, wingwalk_bridge::Result<ChallengeWysiwysContext>> {
        Box::pin(async move {
            let (reply, rx) = oneshot::channel();
            self.actor
                .tx
                .send(StudioCmd::UndoContext { body, reply })
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
            rx.await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?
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
            if _ctx.caller_origin.starts_with("chrome-extension://") {
                return Err(BridgeError::Forbidden(
                    "start native capture from Studio".into(),
                ));
            }
            let (reply, rx) = oneshot::channel();
            self.actor
                .tx
                .send(StudioCmd::BridgeConnectSurface {
                    session: capture::session(&_ctx)?.clone(),
                    body,
                    reply,
                })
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
                .send(StudioCmd::BridgeDisconnectSurface {
                    owner: capture::session(&_ctx)?.id().to_owned(),
                    reply,
                })
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
            rx.await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?
        })
    }

    fn latest_surface_frame<'a>(
        &'a self,
        _ctx: RequestContext,
    ) -> BoxFuture<'a, std::result::Result<Option<SurfaceFrameResponse>, BridgeError>> {
        Box::pin(async move {
            let Some(generation) = self.touch_surface(capture::session(&_ctx)?).await? else {
                return Ok(None);
            };
            // 1. Zero-copy check of `FrameSlot` (screen / device / native capture), cached by `seq`
            //    and encoded off the async executor via `spawn_blocking`.
            if let Some(frame) = self.actor.frame_slot.latest_ref()
                && wingwalk_core::now_ms()
                    .saturating_sub(self.actor.frame_slot.telemetry().last_frame_ms)
                    < 5_000
            {
                let seq = frame.seq;
                let width = frame.width;
                let height = frame.height;
                {
                    let cache = self
                        .actor
                        .png_cache
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if let Some((cached_seq, resp)) = cache.as_ref()
                        && *cached_seq == seq
                        && generation == self.actor.surface_generation.load(Ordering::Acquire)
                    {
                        return Ok(Some(resp.clone()));
                    }
                }
                let png = tokio::task::spawn_blocking(move || encode_frame_to_png(&frame))
                    .await
                    .map_err(|e| BridgeError::Internal(format!("png encode task failed: {e}")))?
                    .map_err(BridgeError::Internal)?;
                let resp = SurfaceFrameResponse {
                    mime_type: "image/png".to_owned(),
                    bytes: png,
                    seq,
                    width,
                    height,
                };
                {
                    let mut cache = self
                        .actor
                        .png_cache
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if generation != self.actor.surface_generation.load(Ordering::Acquire) {
                        return Ok(None);
                    }
                    if cache.as_ref().is_none_or(|(prev_seq, _)| seq >= *prev_seq) {
                        *cache = Some((seq, resp.clone()));
                    }
                }
                return Ok(Some(resp));
            }
            // 2. Fallback to encoded JPEG/PNG stream emitted by `wingwalk-helper browser`.
            let enc = self
                .actor
                .encoded_frame
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            Ok(enc.filter(|_| {
                frame_fresh(&self.actor.encoded_at)
                    && generation == self.actor.surface_generation.load(Ordering::Acquire)
            }))
        })
    }

    fn capture_region<'a>(
        &'a self,
        _ctx: RequestContext,
        body: Value,
    ) -> BoxFuture<'a, std::result::Result<Value, BridgeError>> {
        Box::pin(async move {
            let get_f32 = |keys: &[&str]| -> Option<f32> {
                for k in keys {
                    if let Some(v) = body.get(*k).and_then(Value::as_f64) {
                        return Some(v as f32);
                    }
                }
                None
            };
            let x = get_f32(&["x", "xPt"])
                .ok_or_else(|| BridgeError::BadRequest("missing `x`".into()))?;
            let y = get_f32(&["y", "yPt"])
                .ok_or_else(|| BridgeError::BadRequest("missing `y`".into()))?;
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

            let canonical_id = body
                .get("canonicalId")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);

            if let Some(id) = &canonical_id {
                CanonicalProblemId::parse(id)
                    .map_err(|e| BridgeError::BadRequest(e.to_string()))?;
            }
            let surface_generation = self
                .touch_surface(capture::session(&_ctx)?)
                .await?
                .ok_or_else(|| BridgeError::ServiceUnavailable("no live frame available".into()))?;
            let raw_frame = self.actor.frame_slot.latest_ref().filter(|_| {
                wingwalk_core::now_ms()
                    .saturating_sub(self.actor.frame_slot.telemetry().last_frame_ms)
                    < 5_000
            });
            let enc_frame = if raw_frame.is_none() && frame_fresh(&self.actor.encoded_at) {
                self.actor
                    .encoded_frame
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone()
            } else {
                None
            };

            let region = SelectionRegion::new(x, y, w, h, scale);
            let req_w = (w * scale).round().clamp(1.0, 4096.0) as u32;
            let req_h = (h * scale).round().clamp(1.0, 4096.0) as u32;

            let (png_bytes, out_w, out_h, has_live_frame) =
                tokio::task::spawn_blocking(move || -> std::result::Result<_, BridgeError> {
                    if let Some(frame) = raw_frame {
                        let (png, cw, ch) =
                            crop_frame_to_png(&frame, &region).map_err(BridgeError::BadRequest)?;
                        Ok((png, cw, ch, true))
                    } else if let Some(enc) = enc_frame {
                        let (png, cw, ch) = crop_encoded_image_to_png(&enc.bytes, &region)
                            .map_err(BridgeError::BadRequest)?;
                        Ok((png, cw, ch, true))
                    } else {
                        Err(BridgeError::ServiceUnavailable(
                            "no live frame available".into(),
                        ))
                    }
                })
                .await
                .map_err(|e| BridgeError::Internal(format!("capture task failed: {e}")))??;

            let filename = format!("capture-{out_w}x{out_h}.png");
            let result_meta = json!({
                "mimeType": "image/png",
                "width": out_w,
                "height": out_h,
                "requestedWidth": req_w,
                "requestedHeight": req_h,
                "hasLiveFrame": has_live_frame,
                "region": {
                    "x": x,
                    "y": y,
                    "w": w,
                    "h": h,
                    "scaleFactor": scale,
                },
            });

            let (reply, rx) = oneshot::channel();
            self.actor
                .tx
                .send(StudioCmd::BridgeStoreCapture {
                    owner: capture::session(&_ctx)?.id().to_owned(),
                    surface_generation,
                    canonical_id,
                    filename,
                    png_bytes,
                    result_meta,
                    reply,
                })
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
            let generation = self.actor.surface_generation.load(Ordering::Acquire);
            let prepared = rx
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))??;

            let result =
                tokio::task::spawn_blocking(move || execute_transcribe_voice_blocking(prepared))
                    .await
                    .map_err(|e| {
                        BridgeError::Internal(format!("voice transcription task failed: {e}"))
                    })?;
            if generation != self.actor.surface_generation.load(Ordering::Acquire) {
                return Err(BridgeError::ServiceUnavailable(
                    "capture changed during transcription".into(),
                ));
            }
            result
        })
    }
}

fn is_blocked_metadata_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_link_local() || ip == Ipv4Addr::new(100, 100, 100, 200)
}

fn is_obfuscated_ipv4_host(host: &str) -> bool {
    if host.is_empty() || host.contains(':') {
        return false;
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return false;
    }
    let all_numeric_tokens = parts.iter().all(|p| {
        if let Some(hex) = p.strip_prefix("0x") {
            !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
        } else {
            !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())
        }
    });
    if !all_numeric_tokens {
        return false;
    }
    // Canonical dotted-quad IPv4 has 4 decimal parts with no leading zeros (`0x...` or `0251`).
    if parts.len() != 4 {
        return true;
    }
    parts
        .iter()
        .any(|p| p.starts_with("0x") || (p.len() > 1 && p.starts_with('0')))
}

fn validate_surface_url_ssrf(raw: &str) -> std::result::Result<String, BridgeError> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    if let Some(rest) = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
    {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        // Strip any userinfo component before inspecting the host for metadata/SSRF targets.
        let host_port = authority.rsplit('@').next().unwrap_or(authority);
        let raw_host = if let Some(v6) = host_port.strip_prefix('[') {
            v6.split(']').next().unwrap_or("")
        } else {
            host_port.split(':').next().unwrap_or("")
        };
        let host = raw_host.trim_end_matches('.');
        if host == "metadata.google.internal" || host == "metadata.goog" || host == "instance-data"
        {
            return Err(BridgeError::Forbidden(format!(
                "SSRF guard blocked link-local/cloud metadata host `{host}`"
            )));
        }
        if is_obfuscated_ipv4_host(host) {
            return Err(BridgeError::Forbidden(format!(
                "SSRF guard blocked non-canonical numeric IPv4 host `{host}`"
            )));
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            let blocked = match ip {
                IpAddr::V4(v4) => is_blocked_metadata_ipv4(v4),
                IpAddr::V6(v6) => {
                    v6.to_ipv4_mapped().is_some_and(is_blocked_metadata_ipv4)
                        || (v6.segments()[0] & 0xffc0) == 0xfe80
                        || v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
                }
            };
            if blocked {
                return Err(BridgeError::Forbidden(format!(
                    "SSRF guard blocked link-local/cloud metadata IP `{ip}`"
                )));
            }
        }
    }

    validate_device_http_url(trimmed).map_err(|e| {
        let msg = e.to_string();
        let ml = msg.to_ascii_lowercase();
        if ml.contains("metadata")
            || ml.contains("link-local")
            || ml.contains("ssrf")
            || ml.contains("obfuscated")
            || ml.contains("blocked")
            || ml.contains("nat64")
            || ml.contains("6to4")
            || ml.contains("unspecified")
        {
            BridgeError::Forbidden(msg)
        } else {
            BridgeError::BadRequest(msg)
        }
    })
}

/// Reads a single newline-terminated header line from `reader` bounded strictly to `max_bytes`
/// so a misbehaving child process cannot OOM Studio with an unterminated line.
fn read_bounded_header_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> Option<String> {
    let mut buf = Vec::with_capacity(64);
    loop {
        let chunk = match reader.fill_buf() {
            Ok(c) => c,
            Err(_) => return None,
        };
        if chunk.is_empty() {
            return if buf.is_empty() {
                None
            } else {
                String::from_utf8(buf).ok()
            };
        }
        if let Some(nl) = chunk.iter().position(|&b| b == b'\n') {
            let take = nl + 1;
            if buf.len().saturating_add(take) > max_bytes {
                return None;
            }
            buf.extend_from_slice(&chunk[..take]);
            reader.consume(take);
            return String::from_utf8(buf).ok();
        }
        let len = chunk.len();
        if buf.len().saturating_add(len) > max_bytes {
            return None;
        }
        buf.extend_from_slice(chunk);
        reader.consume(len);
    }
}

fn frame_fresh(at: &AtomicU64) -> bool {
    let ms = at.load(Ordering::Acquire);
    ms > 0 && ms != u64::MAX && wingwalk_core::now_ms().saturating_sub(ms) < 5_000
}

fn spawn_frame_reader(
    stdout: std::process::ChildStdout,
    encoded_slot: Arc<Mutex<Option<SurfaceFrameResponse>>>,
    expected_gen: u64,
    active_gen: Arc<AtomicU64>,
    global_seq: Arc<AtomicU64>,
    encoded_at: Arc<AtomicU64>,
) {
    let _ = std::thread::Builder::new()
        .name("wingwalk-browser-frames".into())
        .spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                if active_gen.load(Ordering::Acquire) != expected_gen {
                    break;
                }
                let Some(line) =
                    read_bounded_header_line(&mut reader, MAX_HELPER_HEADER_LINE_BYTES)
                else {
                    break;
                };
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
                    let Some((width, height)) = encoded_image_dimensions(&payload) else {
                        break;
                    };
                    if width > 8192
                        || height > 8192
                        || u64::from(width) * u64::from(height) > 32_000_000
                    {
                        break;
                    }
                    let mime_type = if payload.starts_with(b"\x89PNG\r\n\x1a\n") {
                        "image/png".to_owned()
                    } else {
                        "image/jpeg".to_owned()
                    };
                    let mut guard = encoded_slot.lock().unwrap_or_else(|e| e.into_inner());
                    if active_gen.load(Ordering::Acquire) != expected_gen {
                        break;
                    }
                    let seq = global_seq.fetch_add(1, Ordering::Relaxed).saturating_add(1);
                    encoded_at.store(wingwalk_core::now_ms(), Ordering::Release);
                    *guard = Some(SurfaceFrameResponse {
                        mime_type,
                        bytes: payload,
                        seq,
                        width,
                        height,
                    });
                }
            }
            let mut guard = encoded_slot.lock().unwrap_or_else(|e| e.into_inner());
            if active_gen.load(Ordering::Acquire) == expected_gen {
                *guard = None;
                encoded_at.store(u64::MAX, Ordering::Release);
            }
        });
}

fn spawn_capture(
    actor: &mut StudioActor,
    mut command: Command,
) -> std::result::Result<(), BridgeError> {
    command.stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut child = SupervisedChild::spawn(command)
        .map_err(|e| BridgeError::ServiceUnavailable(e.to_string()))?;
    let stdout = child
        .child_mut()
        .and_then(|c| c.stdout.take())
        .ok_or_else(|| BridgeError::ServiceUnavailable("capture source has no stream".into()))?;
    spawn_frame_reader(
        stdout,
        actor.encoded_frame.clone(),
        actor.surface_generation.load(Ordering::Acquire),
        actor.surface_generation.clone(),
        actor.global_frame_seq.clone(),
        actor.encoded_at.clone(),
    );
    actor.helper_browser = Some(child);
    Ok(())
}

fn ssh_capture_command(
    actor: &StudioActor,
    transport: &SshMuxTransport,
) -> std::result::Result<Command, BridgeError> {
    let target = transport.config();
    let configured = actor
        .profile
        .config
        .sites
        .iter()
        .filter(|s| s.kind == wingwalk_core::config::TargetKind::Ssh)
        .filter_map(|site| site.ssh.as_ref())
        .find(|ssh| {
            ssh.host == target.host
                && ssh.user == target.user
                && ssh.port.unwrap_or(22) == target.port.unwrap_or(22)
        })
        .ok_or_else(|| {
            BridgeError::Forbidden(
                "SSH capture requires a matching configured site, user and port".into(),
            )
        })?;
    let mut cfg = target.clone();
    cfg.identity_file = configured.identity_file.clone();
    // Each capture has its own lifetime. Never reuse or persist a control socket,
    // or load an SSH config containing a ProxyCommand or local forwarding rules.
    cfg.control_dir = PathBuf::from("/tmp");
    let strict = SshMuxTransport::new(cfg).map_err(|e| BridgeError::BadRequest(e.to_string()))?;
    let args = strict
        .build_exec_args(&[
            "wingwalk-helper",
            "stream",
            "--fps",
            &configured.capture_fps.clamp(1, 30).to_string(),
            "--max-width",
            &configured.max_width.clamp(320, 3840).to_string(),
        ])
        .map_err(|e| BridgeError::BadRequest(e.to_string()))?;
    let mut command = Command::new("/usr/bin/ssh");
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .args([
            "-F",
            "/dev/null",
            "-S",
            "none",
            "-o",
            "ControlMaster=no",
            "-o",
            "ControlPersist=no",
            "-o",
            "IdentityAgent=none",
        ])
        .args(args);
    Ok(command)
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
                host_key_policy: HostKeyPolicy::StrictKnownHosts,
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

    let native = body.get("nativeCapture").and_then(Value::as_bool) == Some(true);
    let helper = || {
        locate_wingwalk_helper().map(Command::new).ok_or_else(|| {
            BridgeError::ServiceUnavailable("wingwalk-helper is required for native video".into())
        })
    };
    let command = match &parsed {
        ParsedSurfaceTarget::Screen { .. } if native => {
            let mut cmd = helper()?;
            cmd.args(["stream", "--fps", "6", "--max-width", "1920"]);
            Some(cmd)
        }
        ParsedSurfaceTarget::SshPty { transport, .. } if native => {
            Some(ssh_capture_command(actor, transport)?)
        }
        ParsedSurfaceTarget::Device { url, .. } if native => {
            let config = &actor.profile.config;
            let target = config
                .streamed_targets
                .iter()
                .chain(config.sites.iter().filter_map(|s| s.streamed.as_ref()))
                .find(|t| t.frame_url == *url)
                .ok_or_else(|| {
                    BridgeError::Forbidden("video requires an exact configured stream URL".into())
                })?;
            let mut cmd = helper()?;
            cmd.args([
                "video-mirror",
                "--url",
                url,
                "--fps",
                &target.max_fps.clamp(1, 30).to_string(),
            ]);
            Some(cmd)
        }
        _ => None,
    };
    actor.disconnect_surface_internal();
    if let Some(cmd) = command {
        spawn_capture(actor, cmd)?;
    }
    let initial_status = if native { "connecting" } else { "slot_only" };
    match parsed {
        ParsedSurfaceTarget::Screen { label } => {
            actor.frame_slot.set_status(false, None);
            actor.safety.surface_kind = SurfaceKind::LocalDesktop;
            actor.safety.remote_host = None;
            actor.active_surface = ActiveSurfaceState {
                status: initial_status.to_owned(),
                kind: "screen".to_owned(),
                surface_kind: SurfaceKind::LocalDesktop,
                label,
                target: None,
                warning: None,
            };
        }
        ParsedSurfaceTarget::Browser { url, label } => {
            let mut warning = None;
            let status = if let Some(binary) = locate_wingwalk_helper() {
                let mut cmd = Command::new(binary);
                cmd.args([
                    "browser", "--url", &url, "--width", "1280", "--height", "800", "--fps", "6",
                ]);
                spawn_capture(actor, cmd)?;
                "connecting"
            } else {
                warning = Some("wingwalk-helper is required for the browser".into());
                "degraded"
            };
            actor.frame_slot.set_status(false, warning.clone());
            actor.safety.surface_kind = SurfaceKind::Browser;
            actor.safety.remote_host = Some(url.clone());
            actor.active_surface = ActiveSurfaceState {
                status: status.to_owned(),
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
            actor.frame_slot.set_status(false, None);
            actor.safety.surface_kind = if native {
                SurfaceKind::SshVideo
            } else {
                SurfaceKind::SshTerminal
            };
            actor.safety.remote_host = Some(host_display.clone());
            actor.active_surface = ActiveSurfaceState {
                status: initial_status.to_owned(),
                kind: "ssh_pty".to_owned(),
                surface_kind: actor.safety.surface_kind,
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
            actor.frame_slot.set_status(false, None);
            actor.safety.surface_kind = SurfaceKind::DeviceStream;
            actor.safety.remote_host = Some(url.clone());
            actor.active_surface = ActiveSurfaceState {
                status: initial_status.to_owned(),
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

    let media_id = body
        .get("mediaId")
        .or_else(|| body.get("mediaRefId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            BridgeError::BadRequest(
                "transcribe requires `mediaId` referencing an uploaded `audio/wav` blob".into(),
            )
        })?;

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
    Ok(PreparedTranscribeInput {
        media_id: media_id.to_owned(),
        bytes: item.bytes.clone(),
        locale,
    })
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

    let stt_dir = EphemeralSandbox::new("studio-stt")
        .map_err(|e| BridgeError::Internal(format!("stt temp dir error: {e}")))?;
    let tmp_wav = stt_dir.path().join(format!("stt-{}.wav", random_hex(8)));
    write_private_file(&tmp_wav, &input.bytes)
        .map_err(|e| BridgeError::Internal(format!("stt temp wav write error: {e}")))?;
    let stt_res = transcribe_via_helper(
        &helper_bin,
        &tmp_wav,
        &input.locale,
        Duration::from_secs(30),
    );
    let _ = std::fs::remove_file(&tmp_wav);
    let payload = stt_res.map_err(|e| BridgeError::Internal(e.to_string()))?;
    Ok(json!({
        "text": payload.text,
        "segments": payload.segments,
        "warning": payload.warning,
        "onDevice": payload.on_device,
        "locale": input.locale,
        "mediaId": input.media_id,
    }))
}

fn collect_explain_media_ids(actor: &StudioActor, body: &Value, cid: &str) -> Vec<String> {
    let mut ids = Vec::new();
    let mut push_unique = |raw: &str| {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && !ids.iter().any(|existing| existing == trimmed) {
            ids.push(trimmed.to_owned());
        }
    };
    if let Some(arr) = body.get("mediaIds").and_then(Value::as_array) {
        for v in arr {
            if let Some(s) = v.as_str() {
                push_unique(s);
            }
        }
    }
    if let Some(s) = body
        .get("mediaId")
        .or_else(|| body.get("mediaRefId"))
        .and_then(Value::as_str)
    {
        push_unique(s);
    }
    if body.get("mediaIds").is_none()
        && body.get("mediaId").is_none()
        && body.get("mediaRefId").is_none()
        && let Some(cap) = actor.session_captures.get(cid)
        && let Some(s) = cap.get("mediaId").and_then(Value::as_str)
    {
        push_unique(s);
    }
    ids
}

fn stage_explain_visual_attachment(
    actor: &StudioActor,
    media_ids: &[String],
) -> std::result::Result<(Option<VisualAttachment>, Option<EphemeralSandbox>), BridgeError> {
    if media_ids.is_empty() {
        return Ok((None, None));
    }
    if media_ids
        .iter()
        .any(|id| !actor.media_store.contains_key(id))
    {
        return Err(BridgeError::BadRequest("unknown or expired media".into()));
    }
    let mut images = media_ids
        .iter()
        .filter_map(|id| actor.media_store.get(id).map(|item| (id, item)))
        .filter(|(_, item)| {
            matches!(
                item.meta.mime_type.to_ascii_lowercase().as_str(),
                "image/png" | "image/jpeg"
            )
        });
    let Some((id, item)) = images.next() else {
        return Ok((None, None));
    };
    if images.next().is_some() {
        return Err(BridgeError::BadRequest(
            "attach one image per explanation".into(),
        ));
    }
    let media_dir =
        EphemeralSandbox::new("studio-image").map_err(|e| BridgeError::Internal(e.to_string()))?;
    let ext = if item.meta.mime_type.eq_ignore_ascii_case("image/jpeg") {
        "jpg"
    } else {
        "png"
    };
    let safe_id: String = id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(48)
        .collect();
    let out_path = media_dir.path().join(format!("{safe_id}.{ext}"));
    write_private_file(&out_path, &item.bytes).map_err(|e| BridgeError::Internal(e.to_string()))?;
    let (w, h) = encoded_image_dimensions(&item.bytes)
        .ok_or_else(|| BridgeError::BadRequest("invalid image".into()))?;
    Ok((
        Some(VisualAttachment {
            crop_png_path: out_path.clone(),
            annotated_full_png_path: out_path,
            crop_width_px: w,
            crop_height_px: h,
            full_width_px: w,
            full_height_px: h,
            region_summary: format!("attached media {id} ({w}x{h})"),
        }),
        Some(media_dir),
    ))
}

fn build_explain_watch_context(actor: &StudioActor) -> Option<WatchContextInput> {
    if let Some(ref graph) = actor.watch_graph {
        let raw_anomalies = detect_causal_anomalies(graph);
        let digest = graph.render_salient_digest(&raw_anomalies, 4096);
        let anomaly_summary: Vec<String> = raw_anomalies
            .iter()
            .map(|a| a.to_protocol().summary)
            .collect();
        let duration_ms = actor
            .watch_clock
            .as_ref()
            .map_or(0, SessionClock::elapsed_ms);
        return Some(WatchContextInput {
            session_id: actor
                .watch_session_id
                .clone()
                .unwrap_or_else(|| "watch-live".to_owned()),
            bundle_json_path: None,
            audio_wav_path: None,
            selected_keyframes: Vec::new(),
            fallback_keyframe_paths: Vec::new(),
            transcript: String::new(),
            timeline_digest: digest,
            duration_ms,
            event_count: graph.nodes().len(),
            anomaly_summary,
        });
    }
    actor
        .last_watch_summary
        .as_ref()
        .map(|summary| WatchContextInput {
            session_id: summary.session_id.clone(),
            bundle_json_path: None,
            audio_wav_path: None,
            selected_keyframes: Vec::new(),
            fallback_keyframe_paths: Vec::new(),
            transcript: String::new(),
            timeline_digest: summary.digest.clone(),
            duration_ms: summary.duration_ms,
            event_count: summary.event_count,
            anomaly_summary: summary.anomaly_summary.clone(),
        })
}

fn prepare_bridge_explain(
    actor: &mut StudioActor,
    body: &Value,
) -> std::result::Result<PreparedExplain, BridgeError> {
    let cid = actor
        .canonicalize_explain_body(body)
        .map_err(|e| BridgeError::BadRequest(e.to_string()))?;

    if actor.workspace.session_snapshot(&cid).is_some_and(|s| {
        matches!(
            s.repair,
            RepairState::Staging { .. }
                | RepairState::AwaitingApproval { .. }
                | RepairState::Promoting { .. }
        )
    }) {
        return Err(BridgeError::BadRequest(
            "resolve the pending repair before explaining again".into(),
        ));
    }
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
        Some("murderboard") => DeliberationMode::Murderboard,
        None => actor.profile.config.wingwalk.deliberation,
        _ => return Err(BridgeError::BadRequest("unknown deliberation mode".into())),
    };

    let selected_seats = match body.get("selectedSeats") {
        Some(value) => serde_json::from_value::<Vec<String>>(value.clone())
            .map_err(|_| BridgeError::BadRequest("invalid selectedSeats".into()))?,
        None => Vec::new(),
    };
    let routing = actor.profile.config.wingwalk.routing.clone();
    let seat_count = if matches!(routing, RoutingMode::PinnedSeat(_)) {
        None
    } else {
        actor.profile.config.council.default_seat_count
    };
    let media_ids = collect_explain_media_ids(actor, body, cid.as_str());
    let (visual, media_sandbox) = stage_explain_visual_attachment(actor, &media_ids)?;
    let watch = if let Some(id) = body.get("watchId").and_then(Value::as_str) {
        Some(
            build_explain_watch_context(actor)
                .filter(|w| w.session_id == id)
                .ok_or_else(|| BridgeError::BadRequest("watch unavailable".into()))?,
        )
    } else {
        None
    };
    let (generation, cancel_rx) = actor
        .workspace
        .start_explain(&cid)
        .map_err(|e| BridgeError::BadRequest(e.to_string()))?;
    if watch.is_some() || media_ids.iter().any(|id| actor.watch_media.contains(id)) {
        actor.watch_sessions.insert(cid.as_str().to_owned());
    }
    actor.watch_sessions.retain(|id| {
        CanonicalProblemId::parse(id)
            .ok()
            .is_some_and(|cid| actor.workspace.session_snapshot(&cid).is_some())
    });
    if !media_ids.is_empty() {
        let ids = actor
            .session_media
            .entry(cid.as_str().to_owned())
            .or_default();
        for id in &media_ids {
            if !ids.contains(id) {
                ids.push(id.clone());
            }
        }
    }
    let prior_turns = actor
        .diagnoses
        .remove(cid.as_str())
        .map(|d| vec![(d.headline, d.what_happened)])
        .unwrap_or_default();
    actor.diagnoses.retain(|id, _| {
        CanonicalProblemId::parse(id)
            .ok()
            .is_some_and(|id| actor.workspace.session_snapshot(&id).is_some())
    });

    let mut app_context = body.get("appContext").cloned().unwrap_or_else(
        || json!({ "workspace": actor.profile.workspace_root.display().to_string() }),
    );
    if !media_ids.is_empty()
        && let Some(obj) = app_context.as_object_mut()
    {
        obj.insert("mediaIds".into(), json!(media_ids));
    }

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
        visual,
        watch,
    };

    let request = ExplainRequest {
        subject,
        routing,
        deliberation,
        user_prompt,
        prior_turns,
        app_context,
        exclude_seat_id: None,
        selected_seats,
        seat_count,
        seat_models: BTreeMap::new(),
        seat_efforts: BTreeMap::new(),
        recent_events: Vec::new(),
    };

    Ok(PreparedExplain {
        idle_warn_secs: actor.profile.config.council.checkin_warn_secs,
        heartbeat_secs: actor.profile.config.council.heartbeat_secs,
        media_sandbox,
        cid,
        generation,
        profile_epoch: actor.profile_switch_count,
        cancel_rx,
        workspace_root: actor.profile.workspace_root.clone(),
        request,
    })
}

fn is_valid_profile_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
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
    let canon_ws = std::fs::canonicalize(&ws_path).map_err(|e| {
        BridgeError::BadRequest(format!("failed to canonicalize workspace path: {e}"))
    })?;
    if !actor.allowed_workspaces.contains(&canon_ws) {
        return Err(BridgeError::Forbidden(format!(
            "workspace `{}` is not in the configured profile allowlist",
            canon_ws.display()
        )));
    }

    let name = body
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| {
            canon_ws
                .file_name()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("Workspace")
                .to_owned()
        });

    let id = if let Some(explicit_id) = body
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !is_valid_profile_id(explicit_id) {
            return Err(BridgeError::BadRequest(format!(
                "invalid profile id `{explicit_id}`: must match [a-z0-9_-]{{1,64}}"
            )));
        }
        explicit_id.to_owned()
    } else {
        // Explicit site IDs remain separate. An ordinary folder switch has
        // the same identity as a direct launch, irrespective of display name.
        ProjectProfile::LOCAL_SITE.to_owned()
    };

    // JournalStore scopes each record by canonical workspace independently of the UI label.
    let next_journal = actor.profile.journal_dir.clone();
    let next = ProjectProfile::try_local(id, name, canon_ws, next_journal)
        .map_err(|e| BridgeError::BadRequest(e.to_string()))?;
    actor
        .switch_profile(next)
        .map_err(|e| BridgeError::BadRequest(e.to_string()))?;
    Ok(actor.studio_state_json(mutations_enabled))
}

fn parse_watch_event_kind(body: &Value) -> std::result::Result<WatchEventKind, BridgeError> {
    if let Ok(parsed) = serde_json::from_value::<WatchEventKind>(body.clone()) {
        return Ok(parsed);
    }
    let tag = body
        .get("type")
        .or_else(|| body.get("kind"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            BridgeError::BadRequest("missing watch event `type` (or `kind`) discriminator".into())
        })?;

    let str_field = |keys: &[&str], default: &str| -> String {
        keys.iter()
            .find_map(|k| body.get(*k).and_then(Value::as_str))
            .unwrap_or(default)
            .to_owned()
    };
    let opt_str_field = |keys: &[&str]| -> Option<String> {
        keys.iter()
            .find_map(|k| body.get(*k).and_then(Value::as_str))
            .map(str::to_owned)
    };
    let f32_field = |keys: &[&str], default: f32| -> f32 {
        keys.iter()
            .find_map(|k| body.get(*k).and_then(Value::as_f64))
            .map_or(default, |v| v as f32)
    };
    let u64_field = |keys: &[&str], default: u64| -> u64 {
        keys.iter()
            .find_map(|k| body.get(*k).and_then(Value::as_u64))
            .unwrap_or(default)
    };
    let str_vec_field = |key: &str| -> Vec<String> {
        body.get(key)
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    };

    let kind = match tag {
        "click" | "pointer_click" => WatchEventKind::PointerClick {
            x: f32_field(&["x"], 0.0),
            y: f32_field(&["y"], 0.0),
            button: str_field(&["button"], "left"),
            target: opt_str_field(&["target", "targetSelector", "targetText"]),
        },
        "pointer_move" => WatchEventKind::PointerMove {
            x: f32_field(&["x"], 0.0),
            y: f32_field(&["y"], 0.0),
        },
        "scroll" => WatchEventKind::Scroll {
            dx: f32_field(&["dx"], 0.0),
            dy: f32_field(&["dy"], 0.0),
        },
        "key_press" => WatchEventKind::KeyPress {
            key: str_field(&["key"], ""),
            modifiers: str_vec_field("modifiers"),
            redacted: body
                .get("redacted")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        },
        "route_change" => WatchEventKind::RouteChange {
            from: str_field(&["from"], ""),
            to: str_field(&["to"], ""),
        },
        "dom_mutation" => {
            let added = u64_field(&["addedNodes", "added_nodes"], 0) as usize;
            let removed = u64_field(&["removedNodes", "removed_nodes"], 0) as usize;
            let node_count = body
                .get("node_count")
                .or_else(|| body.get("nodeCount"))
                .and_then(Value::as_u64)
                .map_or(added.saturating_add(removed), |v| v as usize);
            WatchEventKind::DomMutation {
                summary: str_field(&["summary"], "dom mutation"),
                node_count,
            }
        }
        "network" | "network_request" | "network_call" => WatchEventKind::NetworkRequest {
            method: str_field(&["method"], "GET"),
            url: str_field(&["url"], "/"),
            status: body.get("status").and_then(Value::as_u64).map(|v| v as u16),
            duration_ms: body
                .get("durationMs")
                .or_else(|| body.get("duration_ms"))
                .and_then(Value::as_u64),
        },
        "network_error" => WatchEventKind::NetworkError {
            method: str_field(&["method"], "GET"),
            url: str_field(&["url"], "/"),
            message: str_field(&["message", "errorSnippet"], "network error"),
        },
        "console" | "console_log" => WatchEventKind::ConsoleLog {
            level: str_field(&["level"], "info"),
            message: str_field(&["message"], ""),
        },
        "app_log" => WatchEventKind::AppLog {
            level: str_field(&["level"], "info"),
            source: str_field(&["source"], "app"),
            message: str_field(&["message"], ""),
        },
        "state_diff" => WatchEventKind::StateDiff {
            path: str_field(&["path"], ""),
            before: body.get("before").cloned().unwrap_or(Value::Null),
            after: body.get("after").cloned().unwrap_or(Value::Null),
        },
        "frame_timing" | "frame_spike" => WatchEventKind::FrameTiming {
            dt_ms: f32_field(&["dtMs", "dt_ms"], 16.6),
        },
        "layout_shift" => {
            let first_source = body
                .get("sources")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_str)
                .map(str::to_owned);
            WatchEventKind::LayoutShift {
                score: f32_field(&["score", "value"], 0.0),
                selector: opt_str_field(&["selector"]).or(first_source),
            }
        }
        "keyframe" => WatchEventKind::Keyframe {
            label: str_field(&["label"], "keyframe"),
            png_path: PathBuf::from(str_field(&["pngPath", "png_path"], "")),
            width_px: u64_field(&["widthPx", "width_px"], 0) as u32,
            height_px: u64_field(&["heightPx", "height_px"], 0) as u32,
            changed_ratio_pct: body
                .get("changedRatioPct")
                .or_else(|| body.get("changed_ratio_pct"))
                .and_then(Value::as_u64)
                .map(|v| v as u16),
        },
        "region_highlight" => WatchEventKind::RegionHighlight {
            x_pt: f32_field(&["xPt", "x_pt", "x"], 0.0),
            y_pt: f32_field(&["yPt", "y_pt", "y"], 0.0),
            width_pt: f32_field(&["widthPt", "width_pt", "width", "w"], 0.0),
            height_pt: f32_field(&["heightPt", "height_pt", "height", "h"], 0.0),
            visual: None,
            note: opt_str_field(&["note", "regionSummary", "targetSelector", "targetText"]),
        },
        "voice_transcript" => WatchEventKind::VoiceTranscript {
            start_ms: u64_field(&["startMs", "start_ms"], 0),
            end_ms: u64_field(&["endMs", "end_ms"], 0),
            text: str_field(&["text"], ""),
            confidence: body
                .get("confidence")
                .and_then(Value::as_f64)
                .map(|v| v as f32),
            is_final: body
                .get("isFinal")
                .or_else(|| body.get("is_final"))
                .and_then(Value::as_bool)
                .unwrap_or(true),
        },
        // Canonical TypeScript WatchEventKind variants preserved losslessly as Custom nodes:
        "session_start" | "pointer_drag" | "pointer_path" | "pointer_dwell" | "text_input"
        | "focus_change" | "viewport_resize" | "long_task" => WatchEventKind::Custom {
            name: tag.to_owned(),
            payload: body.clone(),
        },
        "custom" => WatchEventKind::Custom {
            name: str_field(&["name"], "custom"),
            payload: body.get("payload").cloned().unwrap_or(Value::Null),
        },
        other => {
            return Err(BridgeError::BadRequest(format!(
                "unsupported watch event type `{other}`"
            )));
        }
    };
    Ok(kind)
}

fn check_watch(
    actor: &StudioActor,
    owner: &str,
    body: &Value,
) -> std::result::Result<(), BridgeError> {
    if actor.watch_graph.is_none()
        || actor.watch_session_id.as_deref() != body.get("watchId").and_then(Value::as_str)
    {
        return Err(BridgeError::BadRequest(
            "missing or inactive watchId".into(),
        ));
    }
    if actor.watch_owner.as_deref() != Some(owner) {
        return Err(BridgeError::Forbidden("different watch owner".into()));
    }
    Ok(())
}

fn handle_bridge_watch_event(
    actor: &mut StudioActor,
    body: &Value,
) -> std::result::Result<Value, BridgeError> {
    // Fail closed when Watch Me is not active (never silently resurrect capture after Panic Discard!).
    if actor.watch_graph.is_none() {
        return Err(BridgeError::BadRequest(
            "watch session is not active; call POST /api/watch/start first".into(),
        ));
    }
    let kind = parse_watch_event_kind(body)?;

    let seq = if let Some(t) = body.get("tMs").and_then(Value::as_u64) {
        if t > actor
            .watch_clock
            .as_ref()
            .map_or(0, SessionClock::elapsed_ms)
            .saturating_add(5000)
        {
            return Err(BridgeError::BadRequest(
                "event time outside active watch".into(),
            ));
        }
        actor
            .watch_graph
            .as_mut()
            .map(|g| g.record_at(t, kind))
            .unwrap_or(0)
    } else {
        actor.record_watch_event(kind).unwrap_or(0)
    };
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
    let sensors = actor.current_watch_sensors();

    Ok(json!({
        "seq": seq,
        "framesCaptured": sensors.frames_captured,
        "elapsedSecs": sensors.elapsed_secs,
        "anomalies": anomalies,
    }))
}

fn parse_cid_from_body(body: &Value) -> std::result::Result<CanonicalProblemId, BridgeError> {
    let raw = body
        .get("canonicalId")
        .or_else(|| body.get("sessionId"))
        .and_then(Value::as_str)
        .ok_or_else(|| BridgeError::BadRequest("missing canonicalId".into()))?;
    CanonicalProblemId::parse(raw).map_err(|e| BridgeError::BadRequest(e.to_string()))
}

fn prepare_bridge_stage_repair(
    actor: &mut StudioActor,
    body: &Value,
) -> std::result::Result<PreparedStageRepair, BridgeError> {
    let cid = parse_cid_from_body(body)?;

    if actor.workspace.session_snapshot(&cid).is_some_and(|s| {
        matches!(
            s.explain,
            wingwalk_repair::ExplainState::Running { .. }
                | wingwalk_repair::ExplainState::Failed { .. }
                | wingwalk_repair::ExplainState::Diagnosed {
                    murderboard_blocked: true,
                    ..
                }
        )
    }) {
        return Err(BridgeError::BadRequest(
            "diagnosis incomplete or blocked".into(),
        ));
    }
    // Pre-validate `edits` BEFORE allocating a git worktree so invalid/traversal/empty payloads
    // never spawn a throwaway worktree on disk (F-013).
    let auto_diagnosis = if body.get("edits").is_none() {
        if actor.council_mode != CouncilRunMode::Live {
            return Err(BridgeError::BadRequest(
                "simulation requires explicit edits".into(),
            ));
        }
        let diagnosis = actor
            .diagnoses
            .get(cid.as_str())
            .filter(|d| !d.fix_plan.trim().is_empty())
            .ok_or_else(|| {
                BridgeError::BadRequest("a current fixable diagnosis is required".into())
            })?;
        let resolver = diagnosis.supporting_resolver().ok_or_else(|| {
            BridgeError::BadRequest("a supporting proposal writer is required".into())
        })?;
        Some((
            diagnosis.clone(),
            RoutingMode::PinnedSeat(resolver.to_owned()),
        ))
    } else {
        None
    };
    let empty = serde_json::Map::new();
    let edits_obj = if auto_diagnosis.is_some() {
        &empty
    } else {
        body.get("edits")
            .and_then(Value::as_object)
            .filter(|m| !m.is_empty())
            .ok_or_else(|| {
                BridgeError::BadRequest(
                    "`edits` must be a non-empty object mapping relative paths to string or null"
                        .into(),
                )
            })?
    };

    let mut validated_edits: Vec<(PathBuf, Option<String>)> = Vec::with_capacity(edits_obj.len());
    for (rel_path, content_val) in edits_obj {
        let rel = Path::new(rel_path);
        wingwalk_repair::validate_rel_path(rel)
            .map_err(|e| BridgeError::BadRequest(e.to_string()))?;
        if wingwalk_repair::path_has_symlink_component(&actor.profile.workspace_root, rel) {
            return Err(BridgeError::Forbidden(
                "staged path contains a symlink".into(),
            ));
        }
        let text_opt = if let Some(text) = content_val.as_str() {
            Some(text.to_owned())
        } else if content_val.is_null() {
            None
        } else {
            return Err(BridgeError::BadRequest(format!(
                "edit value for `{rel_path}` must be a string or null"
            )));
        };
        validated_edits.push((rel.to_path_buf(), text_opt));
    }

    let paths = edits_obj.keys().cloned().collect::<Vec<_>>();
    wingwalk_repair::enforce_extension_policy(
        &actor.profile.workspace_root,
        &paths,
        &actor.workspace.policy().allowed_extensions,
    )
    .map_err(|e| BridgeError::BadRequest(e.to_string()))?;
    let (lease, cancel_rx) = actor.workspace.prepare_staging(&cid).map_err(|e| match e {
        wingwalk_repair::RepairError::PolicyViolation(_)
        | wingwalk_repair::RepairError::ToctouViolation(_)
        | wingwalk_repair::RepairError::StaleGeneration { .. }
        | wingwalk_repair::RepairError::InvalidTransition { .. }
        | wingwalk_repair::RepairError::UndoConflict(_)
        | wingwalk_repair::RepairError::Canceled => BridgeError::BadRequest(e.to_string()),
        wingwalk_repair::RepairError::SessionNotFound(_)
        | wingwalk_repair::RepairError::BackupNotFound(_) => BridgeError::NotFound(e.to_string()),
        other => BridgeError::Internal(other.to_string()),
    })?;

    let headline = body
        .get("headline")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let summary = body
        .get("summary")
        .and_then(Value::as_str)
        .map(str::to_owned);

    let patch = auto_diagnosis.map(|(diagnosis, routing)| {
        let request = PatchRequest {
            workspace_root: lease.patch_root.clone(),
            subject: CalloutSubjectInput {
                element_id: cid.as_str().to_owned(),
                title: diagnosis.headline,
                category: "Studio".into(),
                current_value: String::new(),
                ui_hint: diagnosis.what_happened,
                is_warning_or_error: true,
                visual: None,
                watch: None,
            },
            fix_title: diagnosis.fix_title,
            fix_plan: diagnosis.fix_plan,
            routing,
            user_notes: body
                .get("userNotes")
                .and_then(Value::as_str)
                .map(str::to_owned),
            seat_models: BTreeMap::new(),
            seat_efforts: BTreeMap::new(),
        };
        (request, cancel_rx)
    });
    Ok(PreparedStageRepair {
        patch,
        profile_epoch: actor.profile_switch_count,
        cid,
        lease,
        edits: validated_edits,
        headline,
        summary,
    })
}

/// Applies staged file edits strictly within `patch_root`, walking every path component and
/// failing closed on symlinks or canonicalized escapes outside `patch_root`.
fn apply_staged_edits_no_symlink(
    patch_root: &Path,
    edits: &[(PathBuf, Option<String>)],
) -> std::result::Result<(), BridgeError> {
    let root_meta = std::fs::symlink_metadata(patch_root)
        .map_err(|e| BridgeError::Internal(format!("patch root unavailable: {e}")))?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(BridgeError::Forbidden(
            "patch root must be a real non-symlink directory".into(),
        ));
    }
    let canon_root = std::fs::canonicalize(patch_root)
        .map_err(|e| BridgeError::Internal(format!("failed to canonicalize patch root: {e}")))?;

    for (rel, content_opt) in edits {
        let mut components = Vec::new();
        for comp in rel.components() {
            match comp {
                Component::Normal(seg) => components.push(seg),
                _ => {
                    return Err(BridgeError::BadRequest(format!(
                        "invalid relative edit path `{}`",
                        rel.display()
                    )));
                }
            }
        }
        let Some((file_seg, parent_segs)) = components.split_last() else {
            return Err(BridgeError::BadRequest("empty edit path".into()));
        };

        let mut cur = canon_root.clone();
        let mut parent_missing_for_delete = false;
        for seg in parent_segs {
            cur.push(seg);
            match std::fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(BridgeError::Forbidden(format!(
                            "refusing to traverse symlink directory `{}` inside staged repair",
                            rel.display()
                        )));
                    }
                    if !meta.is_dir() {
                        return Err(BridgeError::BadRequest(format!(
                            "parent component in `{}` is not a directory",
                            rel.display()
                        )));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if content_opt.is_some() {
                        std::fs::create_dir(&cur).map_err(|ce| {
                            BridgeError::Internal(format!("failed to create dir: {ce}"))
                        })?;
                    } else {
                        parent_missing_for_delete = true;
                        break;
                    }
                }
                Err(e) => {
                    return Err(BridgeError::Internal(format!(
                        "failed to inspect staging path: {e}"
                    )));
                }
            }
        }
        if parent_missing_for_delete {
            continue;
        }

        let canon_parent = std::fs::canonicalize(&cur).map_err(|e| {
            BridgeError::Internal(format!("failed to canonicalize staging parent: {e}"))
        })?;
        if !canon_parent.starts_with(&canon_root) {
            return Err(BridgeError::Forbidden(format!(
                "staged edit path `{}` escapes patch root",
                rel.display()
            )));
        }

        let target = canon_parent.join(file_seg);
        let existing_meta = match std::fs::symlink_metadata(&target) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(BridgeError::Forbidden(format!(
                        "refusing to modify symlink target `{}` inside staged repair",
                        rel.display()
                    )));
                }
                Some(meta)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                return Err(BridgeError::Internal(format!(
                    "failed to inspect staging target: {e}"
                )));
            }
        };

        if let Some(text) = content_opt {
            if let Some(ref meta) = existing_meta
                && !meta.is_file()
            {
                return Err(BridgeError::BadRequest(format!(
                    "staged edit target `{}` is not a regular file",
                    rel.display()
                )));
            }
            std::fs::write(&target, text.as_bytes())
                .map_err(|e| BridgeError::Internal(e.to_string()))?;
        } else if existing_meta.is_some_and(|m| m.is_file()) {
            std::fs::remove_file(&target).map_err(|e| BridgeError::Internal(e.to_string()))?;
        }
    }

    Ok(())
}

fn finalize_bridge_stage_repair(
    actor: &mut StudioActor,
    cid: &CanonicalProblemId,
    generation: RunGeneration,
    headline: Option<String>,
    summary: Option<String>,
) -> std::result::Result<Value, BridgeError> {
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

    let policy = actor.workspace.policy();
    let commands_to_run = policy
        .verify_cmd
        .iter()
        .chain(&policy.build_cmd)
        .map(|cmd| wingwalk_repair::shell_quote_argv(cmd))
        .collect();
    let (vm, bundle) = actor
        .workspace
        .finalize_staging(
            cid,
            generation,
            FinalizeStagingInput {
                headline: headline
                    .or_else(|| cached_diag.as_ref().map(|d| d.fix_title.clone()))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "Staged repair patch".to_owned()),
                summary: summary
                    .or_else(|| cached_diag.as_ref().map(|d| d.fix_plan.clone()))
                    .unwrap_or_default(),
                commands_to_run,
                auth_tier: AuthTier::HardwareKeyStrict,
                gate_kind: ApprovalGateKind::LivePromote,
                murderboard_blocked,
                murderboard_objections,
                questions_for_user,
                ..Default::default()
            },
        )
        .map_err(|e| BridgeError::BadRequest(e.to_string()))?;

    if vm.files.is_empty() {
        return Err(BridgeError::BadRequest("no staged changes".into()));
    }
    Ok(json!({
        "staged": true,
        "canonicalId": cid.as_str(),
        "generation": generation.0,
        "patchSha256": vm.patch_sha256,
        "riskTier": vm.risk_tier,
        "diffText": bundle.preview_diff,
        "approval": vm,
    }))
}

fn verify_action_binding(
    actor: &StudioActor,
    intent: ActionIntent,
    cid: Option<String>,
    receipt: Option<&GateApprovalReceipt>,
) -> std::result::Result<(), BridgeError> {
    // The bridge enforces the effective WebAuthn mode. A supplied receipt must
    // still describe the current operation when it reaches the owning actor.
    if let Some(receipt) = receipt {
        let context = build_challenge_context(actor, intent, cid);
        if receipt.intent != intent
            || receipt.action_binding.as_deref() != Some(context.binding_digest().as_str())
        {
            return Err(BridgeError::Forbidden(
                "action changed since authorization".into(),
            ));
        }
    }
    Ok(())
}

fn validated_approval(
    actor: &StudioActor,
    body: &Value,
    receipt: Option<&GateApprovalReceipt>,
) -> std::result::Result<(CanonicalProblemId, RunGeneration, String), BridgeError> {
    let cid = parse_cid_from_body(body)?;
    let Some(SessionSnapshot {
        repair:
            RepairState::AwaitingApproval {
                generation,
                approval_vm,
                ..
            },
        ..
    }) = actor.workspace.session_snapshot(&cid)
    else {
        return Err(BridgeError::BadRequest("no patch awaiting approval".into()));
    };
    if body.get("patchSha256").and_then(Value::as_str) != Some(approval_vm.patch_sha256.as_str())
        || body
            .get("generation")
            .is_some_and(|g| g.as_u64() != Some(generation.0))
    {
        return Err(BridgeError::BadRequest(
            "current patch digest and generation required".into(),
        ));
    }
    if approval_vm.murderboard_blocked {
        return Err(BridgeError::Forbidden("review blocked".into()));
    }
    if matches!(
        approval_vm.risk_tier,
        RiskTier::T2HighImpact | RiskTier::T3CriticalBlastRadius
    ) && body.get("warningAck").and_then(Value::as_bool) != Some(true)
    {
        return Err(BridgeError::Forbidden(
            "acknowledge the high impact warning".into(),
        ));
    }
    if approval_vm.risk_tier == RiskTier::T3CriticalBlastRadius
        && body.get("typedPhrase").and_then(Value::as_str)
            != Some(format!("APPLY {}", cid.as_str()).as_str())
    {
        return Err(BridgeError::Forbidden(
            "exact critical approval phrase required".into(),
        ));
    }
    verify_action_binding(
        actor,
        ActionIntent::Gate1Approve,
        Some(cid.as_str().to_owned()),
        receipt,
    )?;
    Ok((cid, generation, approval_vm.patch_sha256))
}

fn handle_bridge_approve_repair(
    actor: &mut StudioActor,
    body: &Value,
    gate_receipt: Option<GateApprovalReceipt>,
    tracked: &Job,
) -> std::result::Result<Value, BridgeError> {
    let (cid, active_gen, approved_sha) = validated_approval(actor, body, gate_receipt.as_ref())?;
    tracked.advance("finalizing")?;
    let manifest: BackupManifest = actor
        .workspace
        .approve_and_promote_with_checkpoint(&cid, active_gen, &approved_sha, |manifest| {
            tracked
                .checkpoint(jobs::Proof::Backup(manifest.backup_id.clone()))
                .map_err(|e| wingwalk_repair::RepairError::PolicyViolation(e.to_string()))
        })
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
    if body
        .get("force")
        .is_some_and(|value| value.as_bool() != Some(false))
    {
        return Err(BridgeError::Forbidden("cannot force a restore".into()));
    }
    let outcome = if body.get("backupId").is_some() {
        let (entry, context) = undo::selection(actor, body)?;
        if gate_receipt.as_ref().is_some_and(|receipt| {
            receipt.intent != ActionIntent::Gate1Revert
                || receipt.action_binding.as_deref() != Some(context.binding_digest().as_str())
        }) {
            return Err(BridgeError::Forbidden(
                "restore selection changed since authorization".into(),
            ));
        }
        actor.workspace.restore_retained(&entry)
    } else {
        let Some(SessionSnapshot {
            repair:
                RepairState::Applied {
                    backup_id,
                    can_revert: true,
                    ..
                },
            ..
        }) = actor.workspace.session_snapshot(&cid)
        else {
            return Err(BridgeError::BadRequest("no current applied backup".into()));
        };
        verify_action_binding(
            actor,
            ActionIntent::Gate1Revert,
            Some(cid.as_str().to_owned()),
            gate_receipt.as_ref(),
        )?;
        actor.workspace.undo_repair(&cid, Some(&backup_id), false)
    }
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

pub(crate) fn prepare_deploy_command(
    workspace: &Path,
    root: &Path,
    sandbox: &Path,
    argv: &[String],
) -> std::result::Result<tokio::process::Command, BridgeError> {
    let bin = argv
        .first()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| BridgeError::BadRequest("empty deployment command".into()))?;
    let exe = if Path::new(bin).is_absolute() {
        PathBuf::from(bin)
    } else {
        find_executable(bin, wingwalk_sandbox::home_dir().as_deref())
            .ok_or_else(|| BridgeError::BadRequest("deployment executable missing".into()))?
    }
    .canonicalize()
    .map_err(|e| BridgeError::BadRequest(e.to_string()))?;
    if exe.starts_with(workspace) || !exe.is_file() {
        return Err(BridgeError::Forbidden(
            "deployment requires an external executable".into(),
        ));
    }
    if argv.iter().any(|arg| arg.contains('\0')) {
        return Err(BridgeError::BadRequest(
            "invalid deployment command argument".into(),
        ));
    }
    let args = argv[1..].iter().map(OsString::from).collect::<Vec<_>>();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if exe.metadata()?.permissions().mode() & 0o111 == 0 {
            return Err(BridgeError::BadRequest(
                "deployment command is not executable".into(),
            ));
        }
    }
    confined_build_command(&SandboxContext::new(), &exe, root, sandbox, &args)
        .map_err(|e| BridgeError::Internal(e.to_string()))
}

pub(crate) async fn run_deploy_command(
    cmd: tokio::process::Command,
    deployment: Option<(&crate::jobs::Job, &crate::deploy::Operation)>,
) -> std::result::Result<(i32, String, String), BridgeError> {
    let result = match (
        run_command_captured(cmd, None, DEPLOY_CMD_TIMEOUT).await,
        deployment,
    ) {
        (Ok(result), _) => result,
        (Err(wingwalk_sandbox::SandboxError::Spawn(_)), Some((job, operation))) => {
            job.deploy_spawn_failed(operation)?;
            return Err(BridgeError::RetiredOperation);
        }
        (Err(e), _) => return Err(BridgeError::Internal(e.to_string())),
    };
    if result.0 != 0 {
        return Err(BridgeError::BadRequest(format!(
            "deployment command failed with exit status {}",
            result.0
        )));
    }
    Ok(result)
}

fn prepare_bridge_deploy(
    actor: &StudioActor,
    body: &Value,
    receipt: Option<&GateApprovalReceipt>,
) -> std::result::Result<PreparedDeploy, BridgeError> {
    let argv = actor
        .workspace
        .policy()
        .deploy_cmd
        .clone()
        .filter(|v| !v.is_empty() && !v[0].trim().is_empty())
        .ok_or_else(|| {
            BridgeError::NotImplemented("no `repair.deploy_cmd` configured in wingwalk.toml".into())
        })?;
    let context = build_challenge_context(
        actor,
        ActionIntent::Gate2Deploy,
        body.get("canonicalId")
            .and_then(Value::as_str)
            .map(str::to_owned),
    );
    if receipt.is_some_and(|r| {
        r.intent != ActionIntent::Gate2Deploy
            || r.action_binding.as_deref() != Some(context.binding_digest().as_str())
    }) {
        return Err(BridgeError::Forbidden(
            "deploy authorization no longer matches".into(),
        ));
    }
    let tree_oid = context.artifact_digest;
    if tree_oid.is_empty()
        || body
            .get("expectedTreeOid")
            .is_some_and(|v| v.as_str() != Some(&tree_oid))
    {
        return Err(BridgeError::Forbidden(
            "deploy requires the approved Git tree".into(),
        ));
    }
    if actor.workspace.policy().require_signed_head {
        actor
            .workspace
            .verify_signed_head(Some(&tree_oid))
            .map_err(|e| BridgeError::Forbidden(e.to_string()))?;
    }
    let patch = if !context.canonical_id.is_empty() {
        let cid = parse_cid_from_body(body)?;
        let Some(SessionSnapshot {
            repair:
                RepairState::Applied {
                    patch_sha256,
                    files_modified,
                    ..
                },
            ..
        }) = actor.workspace.session_snapshot(&cid)
        else {
            return Err(BridgeError::BadRequest(
                "selected repair must be applied and committed".into(),
            ));
        };
        Some((patch_sha256, files_modified))
    } else {
        None
    };
    let policy = actor.workspace.policy();
    let checks = policy
        .verify_cmd
        .iter()
        .chain(&policy.build_cmd)
        .cloned()
        .collect();
    let operation_id = jobs::operation_id(body)?;
    Ok(PreparedDeploy {
        operation_id,
        journal_dir: actor.profile.journal_dir.clone(),
        patch,
        checks,
        tree_oid,
        _active: crate::deploy::ActiveDeployment::begin(actor.deploy_active.clone())?,
        profile_name: actor.profile.name.clone(),
        workspace_root: actor.profile.workspace_root.clone(),
        argv,
    })
}

fn build_challenge_context(
    actor: &StudioActor,
    intent: ActionIntent,
    canonical_id: Option<String>,
) -> ChallengeWysiwysContext {
    let cid_str = canonical_id.unwrap_or_default();
    if intent == ActionIntent::Gate1Approve
        && let Ok(cid) = CanonicalProblemId::parse(&cid_str)
        && let Some(SessionSnapshot {
            repair:
                RepairState::AwaitingApproval {
                    approval_vm,
                    generation,
                    ..
                },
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
            summary: format!(
                "{} (profile epoch {}, patch generation {})",
                approval_vm.headline, actor.profile_switch_count, generation.0
            ),
        };
    }

    let mut context = ChallengeWysiwysContext {
        site: actor.profile.id.clone(),
        canonical_id: cid_str.clone(),
        workspace_path: actor.profile.workspace_root.display().to_string(),
        artifact_digest: String::new(),
        risk_tier: RiskTier::T2HighImpact,
        files: Vec::new(),
        risk_flags: Vec::new(),
        commands_to_run: Vec::new(),
        summary: format!(
            "{} on {} (profile epoch {})",
            intent.as_str(),
            actor.profile.name,
            actor.profile_switch_count
        ),
    };
    if intent == ActionIntent::Gate1Revert
        && let Ok(cid) = CanonicalProblemId::parse(&cid_str)
        && let Some(SessionSnapshot {
            repair:
                RepairState::Applied {
                    generation,
                    backup_id,
                    patch_sha256,
                    files_modified,
                    can_revert: true,
                    ..
                },
            ..
        }) = actor.workspace.session_snapshot(&cid)
    {
        context.artifact_digest = patch_sha256;
        context.summary.push_str(&format!(
            ", restore backup {backup_id}, generation {}, without force, files {:?}",
            generation.0, files_modified
        ));
    }
    if intent == ActionIntent::Gate2Deploy {
        context.risk_tier = RiskTier::T3CriticalBlastRadius;
        context.artifact_digest =
            crate::deploy::head_tree(&actor.profile.workspace_root).unwrap_or_default();
        let policy = actor.workspace.policy();
        if let Ok(cid) = CanonicalProblemId::parse(&cid_str)
            && let Some(SessionSnapshot {
                repair:
                    RepairState::Applied {
                        generation,
                        patch_sha256,
                        ..
                    },
                ..
            }) = actor.workspace.session_snapshot(&cid)
        {
            context.summary.push_str(&format!(
                ", repair generation {} digest {patch_sha256}",
                generation.0
            ));
        }
        context.commands_to_run = policy
            .verify_cmd
            .iter()
            .chain(&policy.build_cmd)
            .chain(&policy.deploy_cmd)
            .map(|cmd| wingwalk_repair::shell_quote_argv(cmd))
            .collect();
        context
            .summary
            .push_str(" from the committed Git tree, offline");
    }
    context
}
