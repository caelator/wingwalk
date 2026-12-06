#![forbid(unsafe_code)]

//! Single-owner async [`StudioActor`], non-blocking [`StudioActorHandle`], and
//! [`StudioBridgeService`] implementing [`wingwalk_bridge::BridgeService`].

use crate::error::{Result, StudioError};
use crate::state::{ProjectProfile, StudioSnapshot, StudioTab};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot, watch};
use wingwalk_auth::{ActionIntent, GateApprovalReceipt};
use wingwalk_bridge::{
    BoxFuture, BridgeError, BridgeService, ChallengeWysiwysContext, MediaUploadResult,
    RequestContext,
};
use wingwalk_core::crypto::{random_hex, sha256_hex};
use wingwalk_core::{Clock, SessionClock};
use wingwalk_egui::{SafetyChromeState, WatchSensorState};
use wingwalk_media::FrameSlot;
use wingwalk_platform::SupervisedChild;
use wingwalk_protocol::{
    ApprovalGateKind, ApprovalViewModel, AuthTier, CanonicalProblemId, RiskTier, WatchEventKind,
};
use wingwalk_repair::{
    BackupManifest, FinalizeStagingInput, PatchDiffBundle, RepairPolicy, RepairState,
    RunGeneration, SessionSnapshot, StagingLease, UndoOutcome, WorkspaceActor,
};
use wingwalk_tokens::ThemeKind;
use wingwalk_transports::{HostKeyPolicy, ReconnectPolicy, SshMuxConfig, SshMuxTransport};
use wingwalk_watch::{HybridProblemCanonicalizer, ProblemInput, WatchCausalGraph};

/// Stored binary media blob accepted via `/api/media/upload`.
#[derive(Clone, Debug)]
pub struct StoredMediaItem {
    pub meta: MediaUploadResult,
    pub filename: Option<String>,
    pub bytes: Vec<u8>,
}

/// Single-owner Studio state machine owning the active project's [`WorkspaceActor`],
/// live [`WatchCausalGraph`], zero-copy [`FrameSlot`], out-of-process [`SupervisedChild`]
/// helper browser, and optional [`SshMuxTransport`].
pub struct StudioActor {
    profile: ProjectProfile,
    workspace: WorkspaceActor,
    canonicalizer: HybridProblemCanonicalizer,
    clock: Arc<dyn Clock>,
    active_tab: StudioTab,
    theme: ThemeKind,
    safety: SafetyChromeState,
    watch_sensors: WatchSensorState,
    watch_graph: Option<WatchCausalGraph>,
    frame_slot: Arc<FrameSlot>,
    helper_browser: Option<SupervisedChild>,
    ssh_transport: Option<SshMuxTransport>,
    media_store: BTreeMap<String, StoredMediaItem>,
    deleted_sessions: BTreeMap<String, bool>,
    profile_switch_count: u64,
}

impl StudioActor {
    /// Initializes a [`StudioActor`] for `initial_profile` with an injected [`Clock`].
    pub fn new(initial_profile: ProjectProfile, clock: Arc<dyn Clock>) -> Result<Self> {
        let policy = repair_policy_from_profile(&initial_profile);
        let workspace = WorkspaceActor::new(policy, &initial_profile.journal_dir, clock.clone())?;
        let safety = initial_profile.safety_chrome();
        let ssh_transport = build_ssh_transport_for_profile(&initial_profile);
        let frame_slot = Arc::new(FrameSlot::new(format!("studio:{}", initial_profile.id)));

        Ok(Self {
            profile: initial_profile,
            workspace,
            canonicalizer: HybridProblemCanonicalizer::new(),
            clock,
            active_tab: StudioTab::Cockpit,
            theme: ThemeKind::Dark,
            safety,
            watch_sensors: WatchSensorState::default(),
            watch_graph: None,
            frame_slot,
            helper_browser: None,
            ssh_transport,
            media_store: BTreeMap::new(),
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
    /// browser child so NO capture stream can ever leak across project profiles.
    pub fn stop_all_sensors(&mut self) {
        if let Some(mut graph) = self.watch_graph.take() {
            graph.finalize();
        }
        self.watch_sensors = WatchSensorState::default();
        // Dropping `SupervisedChild` cleanly terminates & reaps the helper process.
        self.helper_browser = None;
    }

    /// Switches the active project profile cleanly:
    /// 1. Stops live mic, Watch Me, and out-of-process helper browser immediately.
    /// 2. Rebuilds [`WorkspaceActor`] and [`SafetyChromeState`] for the new profile.
    pub fn switch_profile(&mut self, next: ProjectProfile) -> Result<StudioSnapshot> {
        self.stop_all_sensors();

        let policy = repair_policy_from_profile(&next);
        let next_workspace = WorkspaceActor::new(policy, &next.journal_dir, self.clock.clone())?;
        let next_safety = next.safety_chrome();
        let next_ssh = build_ssh_transport_for_profile(&next);

        self.profile = next;
        self.workspace = next_workspace;
        self.safety = next_safety;
        self.ssh_transport = next_ssh;
        self.media_store.clear();
        self.deleted_sessions.clear();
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
        // Reap any previously running helper browser first.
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
        let prompt = body.get("userPrompt").and_then(Value::as_str).unwrap_or("");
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
            route_or_url: body.get("route").and_then(Value::as_str).map(str::to_owned),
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
    BridgeExplain {
        body: Value,
        reply: oneshot::Sender<std::result::Result<Value, BridgeError>>,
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
}

/// Async message-passing handle to [`StudioActor`] spawned on an injected
/// `tokio::runtime::Handle` (zero `OwnedRuntime`, zero GUI-thread `block_on`).
#[derive(Clone)]
pub struct StudioActorHandle {
    tx: mpsc::Sender<StudioCmd>,
    snapshot_rx: watch::Receiver<StudioSnapshot>,
    frame_slot: Arc<FrameSlot>,
}

impl StudioActorHandle {
    /// Spawns `actor` onto `handle` without touching or entering the caller's thread runtime.
    #[must_use]
    pub fn spawn(mut actor: StudioActor, handle: &tokio::runtime::Handle) -> Self {
        let initial_snap = actor.snapshot();
        let frame_slot = actor.frame_slot();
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
                            "mutationsEnabled": ctx.mutations_enabled,
                            "repo": snap.repo_identity,
                            "watchLive": snap.watch_sensors.watch_live,
                            "micLive": snap.watch_sensors.mic_live,
                        }));
                    }
                    StudioCmd::BridgeListSessions { reply } => {
                        let sessions: Vec<Value> = actor
                            .workspace
                            .all_sessions()
                            .into_iter()
                            .filter(|s| !actor.deleted_sessions.contains_key(s.session_id.as_str()))
                            .filter_map(|s| serde_json::to_value(s).ok())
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
                        let _ = reply.send(json!({
                            "canonicalId": canonical_id,
                            "session": snap,
                        }));
                    }
                    StudioCmd::BridgeDeleteSession {
                        canonical_id,
                        reply,
                    } => {
                        actor.deleted_sessions.insert(canonical_id.clone(), true);
                        let _ = reply.send(json!({
                            "deleted": true,
                            "canonicalId": canonical_id,
                        }));
                    }
                    StudioCmd::BridgeExplain { body, reply } => {
                        let res = match actor.canonicalize_explain_body(&body) {
                            Ok(cid) => {
                                let (gen_tok, _rx) = actor.workspace.start_explain(&cid);
                                let headline = body
                                    .get("title")
                                    .and_then(Value::as_str)
                                    .unwrap_or("Diagnosis")
                                    .to_owned();
                                let summary = body
                                    .get("userPrompt")
                                    .and_then(Value::as_str)
                                    .unwrap_or("Diagnosed by StudioActor")
                                    .to_owned();
                                let _ = actor.workspace.complete_explain(
                                    &cid,
                                    gen_tok,
                                    headline,
                                    summary,
                                    false,
                                    Vec::new(),
                                );
                                let _ = snapshot_tx.send(actor.snapshot());
                                Ok(json!({
                                    "canonicalId": cid.as_str(),
                                    "generation": gen_tok.0,
                                    "status": "diagnosed",
                                }))
                            }
                            Err(e) => Err(BridgeError::BadRequest(e.to_string())),
                        };
                        let _ = reply.send(res);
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
                }
            }
        });

        Self {
            tx,
            snapshot_rx,
            frame_slot,
        }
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

/// [`wingwalk_bridge::BridgeService`] implementation delegating cleanly to [`StudioActorHandle`].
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
            let (reply, rx) = oneshot::channel();
            self.actor
                .tx
                .send(StudioCmd::BridgeExplain { body, reply })
                .await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
            rx.await
                .map_err(|_| BridgeError::Internal("studio actor closed".into()))?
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
    let (lease, _) = actor
        .workspace
        .prepare_staging(&cid)
        .map_err(|e| BridgeError::Internal(e.to_string()))?;

    // Optional inline file edits (used by bridge tests / deterministic scripted repairs).
    if let Some(edits) = body.get("edits").and_then(Value::as_object) {
        for (rel_path, content_val) in edits {
            let rel = std::path::Path::new(rel_path);
            wingwalk_repair::validate_rel_path(rel)
                .map_err(|e| BridgeError::BadRequest(e.to_string()))?;
            let target = lease.patch_root.join(rel);
            if let Some(text) = content_val.as_str() {
                if let Some(parent) = target.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                std::fs::write(&target, text.as_bytes())
                    .map_err(|e| BridgeError::Internal(e.to_string()))?;
            } else if content_val.is_null() && target.is_file() {
                std::fs::remove_file(&target).map_err(|e| BridgeError::Internal(e.to_string()))?;
            }
        }
    }

    let (vm, _bundle) = actor
        .workspace
        .finalize_staging(
            &cid,
            lease.generation,
            FinalizeStagingInput {
                headline: body
                    .get("headline")
                    .and_then(Value::as_str)
                    .unwrap_or("Staged repair patch")
                    .to_owned(),
                summary: body
                    .get("summary")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                auth_tier: AuthTier::HardwareKeyStrict,
                gate_kind: ApprovalGateKind::LivePromote,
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
        "approval": vm,
    }))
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
