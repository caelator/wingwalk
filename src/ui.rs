use crate::config::{DockCorner, VoiceConfig, WatchConfig};
use crate::repair::{BackgroundTaskSummary, WingwalkRuntime, now_ms, relaunch_current_app};
use crate::subject::{CalloutSubject, DeliberationMode, RepairPhase, RoutingMode};
use crate::vision::{CapturedFrame, SelectionRegion, VisualAttachment};
use crate::voice::{LiveVoiceMetrics, VoiceRecorder, VoiceTranscriptResult, transcribe_wav};
use crate::watch::{EguiWatchObserver, WatchBundle, detect_anomalies};
use egui::Ui;
use egui::{
    Align, Align2, Color32, CornerRadius, Frame, Id, Key, Layout, Margin, Modifiers, Order, Pos2,
    Rect, Response, Sense, Stroke, StrokeKind, Vec2, ViewportCommand,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

static CAPTURE_NONCE: AtomicU64 = AtomicU64::new(1);

/// Active tab inside the expanded bottom-right Wingwalk launcher bubble.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DockTab {
    #[default]
    Chat,
    Jobs,
    Settings,
}

#[derive(Clone, Default)]
struct FrameQueue {
    clicked: Option<(Rect, CalloutSubject)>,
    active_id: Option<String>,
    running_explain: BTreeMap<String, u64>,
    repairs: BTreeMap<String, (RepairPhase, u64)>,
    anchors: BTreeMap<String, Rect>,
}

fn frame_queue_id() -> Id {
    Id::new("wingwalk_frame_queue")
}

/// Target text field populated by standalone microphone dictation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VoiceTarget {
    #[default]
    WatchReview,
    AskApp,
    AreaPrompt,
}

#[doc(hidden)]
#[derive(Clone, Default)]
pub struct WatchObserverHandle(Arc<Mutex<Option<EguiWatchObserver>>>);

impl std::fmt::Debug for WatchObserverHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let active = self.0.lock().map(|g| g.is_some()).unwrap_or(false);
        f.debug_struct("WatchObserverHandle")
            .field("active", &active)
            .finish()
    }
}

#[doc(hidden)]
#[derive(Clone, Default)]
pub struct VoiceRecorderHandle(Arc<Mutex<Option<VoiceRecorder>>>);

impl std::fmt::Debug for VoiceRecorderHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let active = self.0.lock().map(|g| g.is_some()).unwrap_or(false);
        f.debug_struct("VoiceRecorderHandle")
            .field("active", &active)
            .finish()
    }
}

/// Persistent UI state for the `wingwalk` speech-bubble overlay, floating activity pill,
/// interactive **Select Area** marquee box tool, **Watch Me** causal recorder, and microphone dictation.
#[derive(Clone, Debug)]
pub struct CalloutUiState {
    pub active_subject: Option<CalloutSubject>,
    pub anchor_rect: Option<Rect>,
    pub routing: RoutingMode,
    pub follow_up_draft: String,
    pub repair_note_draft: String,
    pub show_council_notes: bool,
    pub app_bundle_path: Option<std::path::PathBuf>,
    /// True while the user is drawing a marquee box on screen (`Select Area` tool active).
    pub selecting_area: bool,
    pub drag_origin: Option<Pos2>,
    pub drag_current: Option<Pos2>,
    /// Region waiting for the next `egui::Event::Screenshot` frame (captured clean without scrim).
    pub pending_capture_region: Option<Rect>,
    /// Optional fixed selection rectangle for deterministic headless doc/preview renders.
    pub preview_selection_rect: Option<Rect>,
    /// User's description of what they see inside the selected box.
    pub area_prompt_draft: String,
    /// True right after capturing a boxed region so the user can describe what to change first.
    pub awaiting_user_description: bool,
    /// Show the persistent Intercom-style launcher FAB + workbench drawer.
    pub show_launcher_bubble: bool,
    /// Whether the persistent launcher bubble drawer is currently expanded.
    pub bubble_open: bool,
    /// Screen corner where the launcher bubble docks.
    pub dock_corner: DockCorner,
    /// Display label on the collapsed launcher bubble.
    pub bubble_label: String,
    /// Active tab inside the expanded launcher bubble (`Chat`, `Jobs`, `Settings`).
    pub active_tab: DockTab,
    /// Selected deliberation protocol (`Parallel`, `Collaborate`, `Murderboard`).
    pub deliberation_mode: DeliberationMode,
    /// Explicitly selected seat IDs (empty = use all available/routing default).
    pub selected_seat_ids: Vec<String>,
    /// Free-form prompt input for the `Ask App` bar inside the launcher bubble.
    pub ask_app_draft: String,
    /// Whether the unified patch diff viewer is expanded.
    pub show_diff: bool,
    /// Explicit acknowledgment required to override a Murderboard blocker verdict.
    pub murderboard_override_ack: bool,
    /// Timestamp when repro bundle was copied (for subtle feedback).
    pub repro_copied_at_ms: Option<u64>,
    /// Watch Me recorder configuration.
    pub watch_config: WatchConfig,
    /// Voice capture & STT configuration.
    pub voice_config: VoiceConfig,
    /// True while Watch Me is actively recording user input & app responses.
    pub watching: bool,
    /// True while microphone capture is active alongside Watch Me.
    pub watch_mic_enabled: bool,
    /// True while standalone microphone dictation is recording.
    pub dictating: bool,
    #[doc(hidden)]
    pub watch_observer: WatchObserverHandle,
    #[doc(hidden)]
    pub voice_recorder: VoiceRecorderHandle,
    #[doc(hidden)]
    pub pending_watch_keyframe: Option<String>,
    #[doc(hidden)]
    pub watch_pill_rect: Option<Rect>,
    /// Completed Watch Me recording ready for user review / submission to AI council.
    pub pending_watch_bundle: Option<WatchBundle>,
    /// Editable spoken/typed note for the Watch Me review card.
    pub watch_note_draft: String,
    /// Toggle for expanding the causal timeline preview inside the review card.
    pub show_watch_timeline: bool,
    #[doc(hidden)]
    pub voice_transcribing: Arc<AtomicBool>,
    #[doc(hidden)]
    pub voice_transcript_slot: Arc<Mutex<Option<(VoiceTarget, VoiceTranscriptResult)>>>,
    pub voice_target: VoiceTarget,
    pub voice_status_note: Option<String>,
    #[doc(hidden)]
    pub watch_keyframe_dir: Option<PathBuf>,
}

impl Default for CalloutUiState {
    fn default() -> Self {
        Self {
            active_subject: None,
            anchor_rect: None,
            routing: RoutingMode::default(),
            follow_up_draft: String::new(),
            repair_note_draft: String::new(),
            show_council_notes: true,
            app_bundle_path: None,
            selecting_area: false,
            drag_origin: None,
            drag_current: None,
            pending_capture_region: None,
            preview_selection_rect: None,
            area_prompt_draft: String::new(),
            awaiting_user_description: false,
            show_launcher_bubble: false,
            bubble_open: false,
            dock_corner: DockCorner::BottomRight,
            bubble_label: "Wingwalk".to_owned(),
            active_tab: DockTab::Chat,
            deliberation_mode: DeliberationMode::Parallel,
            selected_seat_ids: Vec::new(),
            ask_app_draft: String::new(),
            show_diff: true,
            murderboard_override_ack: false,
            repro_copied_at_ms: None,
            watch_config: WatchConfig::default(),
            voice_config: VoiceConfig::default(),
            watching: false,
            watch_mic_enabled: false,
            dictating: false,
            watch_observer: WatchObserverHandle::default(),
            voice_recorder: VoiceRecorderHandle::default(),
            pending_watch_keyframe: None,
            watch_pill_rect: None,
            pending_watch_bundle: None,
            watch_note_draft: String::new(),
            show_watch_timeline: false,
            voice_transcribing: Arc::new(AtomicBool::new(false)),
            voice_transcript_slot: Arc::new(Mutex::new(None)),
            voice_target: VoiceTarget::WatchReview,
            voice_status_note: None,
            watch_keyframe_dir: None,
        }
    }
}

impl CalloutUiState {
    /// Opens or focuses a callout bubble programmatically (useful for tours, shortcuts, or doc renders).
    pub fn open_subject(&mut self, subject: CalloutSubject, anchor: Option<Rect>) {
        self.active_subject = Some(subject);
        self.anchor_rect = anchor;
        self.awaiting_user_description = false;
    }

    /// Toggles the interactive **Select Area** box-drawing mode.
    pub fn toggle_select_area(&mut self) {
        self.selecting_area = !self.selecting_area;
        self.drag_origin = None;
        self.drag_current = None;
        if self.selecting_area {
            self.active_subject = None;
        }
    }

    /// Dismisses the open speech bubble while letting any running council/repair continue in background.
    pub fn close(&mut self) {
        self.active_subject = None;
        self.awaiting_user_description = false;
    }

    /// Starts a live **Watch Me** session recording user inputs, frame metrics, state diffs,
    /// keyframes, and (when `with_mic` is true) live microphone narration.
    pub fn start_watch(
        &mut self,
        ctx: &egui::Context,
        runtime: &WingwalkRuntime,
        target: impl Into<String>,
        with_mic: bool,
    ) {
        if self.watching {
            return;
        }
        if self.dictating {
            self.toggle_dictation(self.voice_target);
        }
        let mut observer = EguiWatchObserver::start(ctx, target, self.watch_config.clone());
        observer
            .session_mut()
            .seed_existing_app_events(&runtime.recent_events());
        let dir = crate::sandbox::private_capture_dir()
            .unwrap_or_else(|_| std::env::temp_dir().join("wingwalk-watch"))
            .join("watch");
        let _ = std::fs::create_dir_all(&dir);
        let session_dir = dir.join(observer.session().session_id());
        let _ = std::fs::create_dir_all(&session_dir);
        self.watch_keyframe_dir = Some(dir);

        if let Ok(mut guard) = self.watch_observer.0.lock() {
            *guard = Some(observer);
        }
        self.watching = true;
        self.pending_watch_bundle = None;
        self.watch_note_draft.clear();
        self.voice_status_note = None;
        self.pending_watch_keyframe = None;
        self.bubble_open = false;

        if with_mic && self.voice_config.enabled {
            let wav_path = session_dir.join("narration.wav");
            match VoiceRecorder::start(wav_path, self.voice_config.vad_threshold_db as f32) {
                Ok(rec) => {
                    if let Ok(mut g) = self.voice_recorder.0.lock() {
                        *g = Some(rec);
                    }
                    self.watch_mic_enabled = true;
                }
                Err(e) => {
                    self.watch_mic_enabled = false;
                    self.voice_status_note = Some(format!("Mic unavailable: {e}"));
                }
            }
        } else {
            self.watch_mic_enabled = false;
        }
    }

    /// Stops an active **Watch Me** session, triggers background local STT if audio was captured,
    /// and opens the Watch Me Review Card in the launcher drawer.
    pub fn stop_watch(&mut self) {
        if !self.watching {
            return;
        }
        self.watching = false;
        self.pending_watch_keyframe = None;
        self.watch_pill_rect = None;

        let observer = self.watch_observer.0.lock().ok().and_then(|mut g| g.take());
        let recorder = if self.watch_mic_enabled {
            self.voice_mic_stop_inner()
        } else {
            None
        };
        self.watch_mic_enabled = false;

        let Some(mut obs) = observer else {
            return;
        };

        let mut wav_to_transcribe = None;
        if let Some(rec) = recorder {
            match rec.stop() {
                Ok(cap) => {
                    obs.session_mut().attach_voice_capture(&cap);
                    if !cap.speech_spans.is_empty() || cap.sample_count > 0 {
                        wav_to_transcribe = Some(cap.wav_path);
                    }
                }
                Err(e) => {
                    self.voice_status_note = Some(format!("Audio stop error: {e}"));
                }
            }
        }

        let bundle = obs.finish();
        self.pending_watch_bundle = Some(bundle);
        self.show_launcher_bubble = true;
        self.bubble_open = true;
        self.active_tab = DockTab::Chat;

        if let Some(wav_path) = wav_to_transcribe {
            self.spawn_stt_job(wav_path, VoiceTarget::WatchReview);
        }
    }

    /// Toggles microphone narration on or off during an active Watch Me session.
    pub fn toggle_watch_mic(&mut self) {
        if !self.watching {
            return;
        }
        if self.watch_mic_enabled {
            if let Some(rec) = self.voice_mic_stop_inner()
                && let Ok(cap) = rec.stop()
                && let Ok(mut g) = self.watch_observer.0.lock()
                && let Some(ref mut obs) = *g
            {
                obs.session_mut().attach_voice_capture(&cap);
            }
            self.watch_mic_enabled = false;
        } else if self.voice_config.enabled {
            let wav_path = self
                .watch_keyframe_dir
                .clone()
                .unwrap_or_else(|| std::env::temp_dir().join("wingwalk-watch"))
                .join(format!("narration-{}.wav", now_ms()));
            match VoiceRecorder::start(wav_path, self.voice_config.vad_threshold_db as f32) {
                Ok(rec) => {
                    if let Ok(mut g) = self.voice_recorder.0.lock() {
                        *g = Some(rec);
                    }
                    self.watch_mic_enabled = true;
                    self.voice_status_note = None;
                }
                Err(e) => {
                    self.voice_status_note = Some(format!("Mic unavailable: {e}"));
                }
            }
        }
    }

    /// Toggles standalone microphone dictation ("explain it in my own words") into `target`.
    pub fn toggle_dictation(&mut self, target: VoiceTarget) {
        if self.watching {
            self.toggle_watch_mic();
            return;
        }
        if self.dictating {
            self.dictating = false;
            if let Some(rec) = self.voice_mic_stop_inner() {
                match rec.stop() {
                    Ok(cap) => {
                        self.spawn_stt_job(cap.wav_path, target);
                    }
                    Err(e) => {
                        self.voice_status_note = Some(format!("Mic capture failed: {e}"));
                    }
                }
            }
        } else if self.voice_config.enabled {
            let dir = crate::sandbox::private_capture_dir()
                .unwrap_or_else(|_| std::env::temp_dir().join("wingwalk-voice"))
                .join("voice");
            let _ = std::fs::create_dir_all(&dir);
            let wav_path = dir.join(format!("dictation-{}.wav", now_ms()));
            match VoiceRecorder::start(wav_path, self.voice_config.vad_threshold_db as f32) {
                Ok(rec) => {
                    if let Ok(mut g) = self.voice_recorder.0.lock() {
                        *g = Some(rec);
                    }
                    self.dictating = true;
                    self.voice_target = target;
                    self.voice_status_note = Some("Listening… click mic again when done.".into());
                }
                Err(e) => {
                    self.voice_status_note = Some(format!("Mic unavailable: {e}"));
                }
            }
        }
    }

    /// Requests an immediate keyframe snapshot if Watch Me is active.
    pub fn request_watch_keyframe(&mut self, label: impl Into<String>) {
        if let Ok(mut g) = self.watch_observer.0.lock()
            && let Some(ref mut obs) = *g
        {
            obs.request_keyframe(label);
        }
    }

    /// Elapsed milliseconds of the active Watch Me session, if running.
    #[must_use]
    pub fn watch_elapsed_ms(&self) -> Option<u64> {
        self.watch_observer
            .0
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(EguiWatchObserver::elapsed_ms))
    }

    /// Attaches an externally captured PNG keyframe (e.g. from desktop HUD `screencapture`)
    /// into the active Watch Me session.
    pub fn push_watch_keyframe_file(&mut self, label: impl Into<String>, png_path: PathBuf) {
        let (w, h) = image::image_dimensions(&png_path).unwrap_or((0, 0));
        if let Ok(mut g) = self.watch_observer.0.lock()
            && let Some(ref mut obs) = *g
        {
            let t_ms = obs.elapsed_ms();
            obs.session_mut()
                .record_keyframe(t_ms, label, png_path, w, h, None);
        }
    }

    /// Live microphone RMS/dBFS/waveform metrics when recording audio.
    #[must_use]
    pub fn live_voice_metrics(&self) -> Option<LiveVoiceMetrics> {
        self.voice_recorder
            .0
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(VoiceRecorder::metrics))
    }

    fn voice_mic_stop_inner(&self) -> Option<VoiceRecorder> {
        self.voice_recorder.0.lock().ok().and_then(|mut g| g.take())
    }

    fn spawn_stt_job(&self, wav_path: PathBuf, target: VoiceTarget) {
        self.voice_transcribing.store(true, Ordering::Relaxed);
        let flag = Arc::clone(&self.voice_transcribing);
        let slot = Arc::clone(&self.voice_transcript_slot);
        let cfg = self.voice_config.clone();
        std::thread::Builder::new()
            .name("wingwalk-stt".into())
            .spawn(move || {
                let res = transcribe_wav(&wav_path, &cfg);
                if let Ok(mut g) = slot.lock() {
                    *g = Some((target, res));
                }
                flag.store(false, Ordering::Relaxed);
            })
            .ok();
    }

    /// Polls any completed background speech-to-text job and applies it to the active UI target.
    pub fn poll_voice_transcript(&mut self) {
        let completed = self
            .voice_transcript_slot
            .lock()
            .ok()
            .and_then(|mut g| g.take());
        let Some((target, res)) = completed else {
            return;
        };
        if let Some(ref warn) = res.warning {
            self.voice_status_note = Some(warn.clone());
        } else if !res.full_text.is_empty() {
            self.voice_status_note = Some(format!("Transcribed via {}", res.engine));
        }

        match target {
            VoiceTarget::WatchReview => {
                if let Some(ref mut bundle) = self.pending_watch_bundle {
                    for seg in &res.segments {
                        if !seg.text.trim().is_empty() {
                            let next_seq =
                                bundle.events.iter().map(|e| e.seq).max().unwrap_or(0) + 1;
                            bundle.events.push(crate::watch::WatchEvent {
                                seq: next_seq,
                                t_ms: seg.start_ms,
                                kind: crate::watch::WatchEventKind::VoiceTranscript {
                                    start_ms: seg.start_ms,
                                    end_ms: seg.end_ms,
                                    text: seg.text.trim().to_owned(),
                                    confidence: seg.confidence,
                                    is_final: seg.is_final,
                                },
                            });
                        }
                    }
                    bundle.events.sort_by_key(|e| (e.t_ms, e.seq));
                    bundle.metrics.voice_segment_count = bundle
                        .events
                        .iter()
                        .filter(|e| {
                            matches!(e.kind, crate::watch::WatchEventKind::VoiceTranscript { .. })
                        })
                        .count();
                    bundle.anomalies = detect_anomalies(&bundle.events);
                    bundle.stt_engine = Some(res.engine);
                    bundle.stt_warning = res.warning;
                    if !res.full_text.trim().is_empty() {
                        bundle.full_transcript = res.full_text.trim().to_owned();
                        if self.watch_note_draft.trim().is_empty() {
                            self.watch_note_draft = bundle.full_transcript.clone();
                        } else {
                            self.watch_note_draft.push(' ');
                            self.watch_note_draft.push_str(res.full_text.trim());
                        }
                    }
                }
            }
            VoiceTarget::AskApp => {
                let text = res.full_text.trim();
                if !text.is_empty() {
                    if !self.ask_app_draft.trim().is_empty() {
                        self.ask_app_draft.push(' ');
                    }
                    self.ask_app_draft.push_str(text);
                }
            }
            VoiceTarget::AreaPrompt => {
                let text = res.full_text.trim();
                if !text.is_empty() {
                    if !self.area_prompt_draft.trim().is_empty() {
                        self.area_prompt_draft.push(' ');
                    }
                    self.area_prompt_draft.push_str(text);
                }
            }
        }
    }

    fn submit_pending_watch(&mut self, runtime: &WingwalkRuntime, app_context: &Value) {
        let Some(mut bundle) = self.pending_watch_bundle.take() else {
            return;
        };
        let note = self.watch_note_draft.trim().to_owned();
        if !note.is_empty() {
            bundle.user_note = note.clone();
        }
        let base_dir = self
            .watch_keyframe_dir
            .clone()
            .unwrap_or_else(|| std::env::temp_dir().join("wingwalk-watch"));
        let json_path = bundle
            .save_to_dir(&base_dir)
            .unwrap_or_else(|_| base_dir.join(&bundle.session_id).join("session.json"));
        let att = bundle.to_attachment(json_path);

        let visual = bundle.visual_captures.last().cloned().or_else(|| {
            bundle.keyframe_paths.last().and_then(|kf| {
                image::image_dimensions(kf)
                    .ok()
                    .map(|(w, h)| VisualAttachment {
                        crop_png_path: kf.clone(),
                        annotated_full_png_path: kf.clone(),
                        crop_width_px: w,
                        crop_height_px: h,
                        full_width_px: w,
                        full_height_px: h,
                        region_summary: format!("Watch Me keyframe ({w}x{h} px)"),
                    })
            })
        });

        let user_prompt = if !note.is_empty() {
            note.clone()
        } else if !bundle.full_transcript.trim().is_empty() {
            bundle.full_transcript.trim().to_owned()
        } else {
            "Analyze the Watch Me causal recording, detected anomalies, and UI responses to identify and fix the bug.".to_owned()
        };

        let subj = CalloutSubject::watch_session(
            format!("watch:{}", bundle.session_id),
            format!("Watch Me · {}", bundle.target),
            user_prompt.clone(),
            att,
            visual,
        );
        self.active_subject = Some(subj.clone());
        self.awaiting_user_description = false;
        self.murderboard_override_ack = false;
        self.watch_note_draft.clear();

        runtime.request_explain_with_options(
            subj,
            self.routing.clone(),
            self.deliberation_mode,
            self.selected_seat_ids.clone(),
            None,
            Some(user_prompt),
            app_context.clone(),
            true,
        );
    }
}

/// Palette derived automatically from the host `egui::Context` visuals (Dark or Light).
#[derive(Clone, Copy)]
struct OverlayPalette {
    surface: Color32,
    surface_alt: Color32,
    border: Color32,
    text: Color32,
    muted: Color32,
    accent: Color32,
    accent_soft: Color32,
    green: Color32,
    green_soft: Color32,
    amber: Color32,
    amber_soft: Color32,
    red: Color32,
    red_soft: Color32,
}

impl OverlayPalette {
    fn from_ctx(ctx: &egui::Context) -> Self {
        if ctx.style().visuals.dark_mode {
            Self {
                surface: Color32::from_rgb(19, 23, 33),
                surface_alt: Color32::from_rgb(26, 32, 46),
                border: Color32::from_rgb(50, 61, 84),
                text: Color32::from_rgb(238, 242, 250),
                muted: Color32::from_rgb(148, 161, 184),
                accent: Color32::from_rgb(96, 165, 250),
                accent_soft: Color32::from_rgb(24, 41, 74),
                green: Color32::from_rgb(52, 211, 153),
                green_soft: Color32::from_rgb(17, 48, 43),
                amber: Color32::from_rgb(251, 191, 36),
                amber_soft: Color32::from_rgb(54, 40, 18),
                red: Color32::from_rgb(248, 113, 113),
                red_soft: Color32::from_rgb(58, 25, 31),
            }
        } else {
            Self {
                surface: Color32::from_rgb(255, 255, 255),
                surface_alt: Color32::from_rgb(244, 247, 252),
                border: Color32::from_rgb(209, 217, 230),
                text: Color32::from_rgb(15, 23, 42),
                muted: Color32::from_rgb(94, 107, 130),
                accent: Color32::from_rgb(37, 99, 235),
                accent_soft: Color32::from_rgb(232, 240, 254),
                green: Color32::from_rgb(5, 150, 105),
                green_soft: Color32::from_rgb(228, 247, 239),
                amber: Color32::from_rgb(217, 119, 6),
                amber_soft: Color32::from_rgb(254, 243, 224),
                red: Color32::from_rgb(220, 38, 38),
                red_soft: Color32::from_rgb(254, 235, 235),
            }
        }
    }
}

/// Seeds frame-scoped active/running/cached callout metadata at the start of each UI frame.
pub fn begin_frame(ctx: &egui::Context, runtime: &WingwalkRuntime, ui_state: &CalloutUiState) {
    let bg_tasks = runtime.background_tasks();
    let mut running_explain = BTreeMap::new();
    let mut repairs = BTreeMap::new();

    for task in &bg_tasks {
        if task.is_repair {
            if let Some(rep) = runtime.repair_progress(&task.canonical_id) {
                repairs.insert(task.canonical_id.clone(), (rep.phase, rep.started_at_ms));
            }
        } else if task.is_running {
            running_explain.insert(task.canonical_id.clone(), task.started_at_ms);
        }
    }

    let queue = FrameQueue {
        clicked: None,
        active_id: ui_state
            .active_subject
            .as_ref()
            .map(|s| runtime.canonicalize(s.clone()).element_id),
        running_explain,
        repairs,
        anchors: BTreeMap::new(),
    };
    ctx.data_mut(|d| d.insert_temp(frame_queue_id(), queue));
}

/// Toolbar button to toggle Wingwalk's **Select Area** marquee box capture (`Cmd/Ctrl + Shift + S`).
pub fn select_area_button(ui: &mut Ui, ui_state: &mut CalloutUiState) -> Response {
    let pal = OverlayPalette::from_ctx(ui.ctx());
    let active = ui_state.selecting_area || ui_state.preview_selection_rect.is_some();
    let (label, fg, bg, border) = if active {
        (
            "Selecting Area… (Esc)",
            pal.amber,
            pal.amber_soft,
            pal.amber,
        )
    } else {
        (
            "Select Area",
            pal.accent,
            pal.accent_soft,
            pal.accent.gamma_multiply(0.55),
        )
    };

    let resp = ui.add(
        egui::Button::new(egui::RichText::new(label).size(12.0).strong().color(fg))
            .fill(bg)
            .stroke(Stroke::new(1.1, border))
            .corner_radius(CornerRadius::same(8)),
    );
    if resp.clicked() {
        ui_state.toggle_select_area();
    }
    resp.on_hover_text(
        "Draw a box around any UI bug to send a 2x Retina crop to Wingwalk (Cmd/Ctrl+Shift+S)",
    )
}

/// Toolbar button to toggle Wingwalk's **Watch Me** causal flight recorder (`Cmd/Ctrl + Shift + R`).
pub fn watch_me_button(
    ui: &mut Ui,
    ui_state: &mut CalloutUiState,
    runtime: &WingwalkRuntime,
    with_mic: bool,
) -> Response {
    let pal = OverlayPalette::from_ctx(ui.ctx());
    let (label, fg, bg, border) = if ui_state.watching {
        ("■ Stop Watch", pal.red, pal.red_soft, pal.red)
    } else {
        (
            "● Watch Me",
            pal.accent,
            pal.accent_soft,
            pal.accent.gamma_multiply(0.55),
        )
    };

    let resp = ui.add(
        egui::Button::new(egui::RichText::new(label).size(12.0).strong().color(fg))
            .fill(bg)
            .stroke(Stroke::new(1.1, border))
            .corner_radius(CornerRadius::same(8)),
    );
    if resp.clicked() {
        if ui_state.watching {
            ui_state.stop_watch();
        } else {
            ui_state.start_watch(ui.ctx(), runtime, "App", with_mic);
        }
    }
    resp.on_hover_text(
        "Record clicks, keys, frame timing, state diffs & voice narration for debugging (Cmd/Ctrl+Shift+R)",
    )
}

/// Toolbar microphone button to dictate "explain it in my own words" into the Ask App input.
pub fn voice_mic_button(ui: &mut Ui, ui_state: &mut CalloutUiState) -> Response {
    let pal = OverlayPalette::from_ctx(ui.ctx());
    let active = ui_state.dictating || ui_state.watch_mic_enabled;
    let transcribing = ui_state.voice_transcribing.load(Ordering::Relaxed);
    let (label, fg, bg, border) = if active {
        ("■ Mic On", pal.red, pal.red_soft, pal.red)
    } else if transcribing {
        ("… STT", pal.amber, pal.amber_soft, pal.amber)
    } else {
        ("🎙 Speak", pal.text, pal.surface_alt, pal.border)
    };

    let resp = ui.add(
        egui::Button::new(egui::RichText::new(label).size(12.0).strong().color(fg))
            .fill(bg)
            .stroke(Stroke::new(1.1, border))
            .corner_radius(CornerRadius::same(8)),
    );
    if resp.clicked() {
        if !ui_state.watching {
            ui_state.show_launcher_bubble = true;
            ui_state.bubble_open = true;
            ui_state.active_tab = DockTab::Chat;
        }
        ui_state.toggle_dictation(VoiceTarget::AskApp);
    }
    if active || transcribing {
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(80));
    }
    resp.on_hover_text("Explain the issue in your own words via microphone")
}

/// Renders a compact `?` badge next to any metric, header, or panel.
///
/// Pulses with live elapsed seconds if a council deliberation or self-repair for this subject is
/// currently running in the background.
pub fn help_badge(ui: &mut Ui, runtime: &WingwalkRuntime, subject: CalloutSubject) -> Response {
    let canon = runtime.canonicalize(subject);
    let pal = OverlayPalette::from_ctx(ui.ctx());
    let (is_active, explain_started, repair_state) = ui.ctx().data(|d| {
        let q = d
            .get_temp::<FrameQueue>(frame_queue_id())
            .unwrap_or_default();
        (
            q.active_id.as_deref() == Some(canon.element_id.as_str()),
            q.running_explain.get(&canon.element_id).copied(),
            q.repairs.get(&canon.element_id).cloned(),
        )
    });

    let now = now_ms();
    let label = if let Some((phase, started)) = &repair_state {
        let secs = now.saturating_sub(*started) / 1000;
        match phase {
            RepairPhase::Completed => "Fixed".to_owned(),
            RepairPhase::Failed => "Err".to_owned(),
            _ => format!("Fix {secs}s"),
        }
    } else if let Some(started) = explain_started {
        format!("{}s", now.saturating_sub(started) / 1000)
    } else {
        "?".to_owned()
    };

    let (fg, bg, border) = if let Some((phase, _)) = &repair_state {
        match phase {
            RepairPhase::Completed => (pal.green, pal.green_soft, pal.green),
            RepairPhase::Failed => (pal.red, pal.red_soft, pal.red),
            _ => (pal.amber, pal.amber_soft, pal.amber),
        }
    } else if explain_started.is_some() || is_active {
        (pal.accent, pal.accent_soft, pal.accent)
    } else {
        (pal.muted, pal.surface_alt, pal.border)
    };

    let btn_size = Vec2::new(if label.len() > 2 { 52.0 } else { 22.0 }, 22.0);
    let (rect, resp) = ui.allocate_exact_size(btn_size, Sense::click());
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(11), bg);
    p.rect_stroke(
        rect,
        CornerRadius::same(11),
        Stroke::new(
            if resp.hovered() || is_active {
                1.4
            } else {
                1.0
            },
            border,
        ),
        StrokeKind::Inside,
    );
    p.text(
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        egui::FontId::proportional(11.5),
        fg,
    );

    if explain_started.is_some() || repair_state.as_ref().is_some_and(|(ph, _)| ph.is_active()) {
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(250));
    }

    let id = canon.element_id.clone();
    ui.ctx().data_mut(|d| {
        let mut q = d
            .get_temp::<FrameQueue>(frame_queue_id())
            .unwrap_or_default();
        q.anchors.insert(id, rect);
        if resp.clicked() {
            q.clicked = Some((rect, canon));
        }
        d.insert_temp(frame_queue_id(), q);
    });

    resp.on_hover_text("Click to explain or self-repair with Wingwalk")
}

/// Renders a high-contrast **"Explain & Fix"** button for warning banners, alerts, or error cards.
pub fn alert_action_button(
    ui: &mut Ui,
    runtime: &WingwalkRuntime,
    subject: CalloutSubject,
    label: &str,
) -> Response {
    let canon = runtime.canonicalize(subject);
    let pal = OverlayPalette::from_ctx(ui.ctx());
    let resp = ui.add(
        egui::Button::new(
            egui::RichText::new(label)
                .size(12.0)
                .strong()
                .color(pal.amber),
        )
        .fill(pal.amber_soft)
        .stroke(Stroke::new(1.1, pal.amber.gamma_multiply(0.65)))
        .corner_radius(CornerRadius::same(8)),
    );

    let rect = resp.rect;
    let id = canon.element_id.clone();
    ui.ctx().data_mut(|d| {
        let mut q = d
            .get_temp::<FrameQueue>(frame_queue_id())
            .unwrap_or_default();
        q.anchors.insert(id, rect);
        if resp.clicked() {
            q.clicked = Some((rect, canon));
        }
        d.insert_temp(frame_queue_id(), q);
    });
    resp
}

/// Renders the **Select Area** marquee overlay (if active), processes screenshot capture events,
/// draws the anchored **Speech-Bubble Callout**, and draws the **Floating Activity Pill**.
pub fn render_overlay(
    ctx: &egui::Context,
    runtime: &WingwalkRuntime,
    ui_state: &mut CalloutUiState,
    app_context: &Value,
) {
    // Keyboard shortcuts: Cmd/Ctrl+Shift+S toggles Select Area; Cmd/Ctrl+Shift+R toggles Watch Me; Esc cancels.
    let (toggle_shortcut, watch_shortcut, esc_pressed) = ctx.input(|i| {
        let toggle = i.key_pressed(Key::S)
            && i.modifiers
                .matches_logically(Modifiers::COMMAND | Modifiers::SHIFT);
        let watch = i.key_pressed(Key::R)
            && i.modifiers
                .matches_logically(Modifiers::COMMAND | Modifiers::SHIFT);
        let esc = i.key_pressed(Key::Escape);
        (toggle, watch, esc)
    });
    if toggle_shortcut {
        ui_state.toggle_select_area();
    } else if watch_shortcut {
        if ui_state.watching {
            ui_state.stop_watch();
        } else {
            ui_state.start_watch(ctx, runtime, "App", ui_state.voice_config.enabled);
        }
    } else if esc_pressed && ui_state.selecting_area {
        ui_state.selecting_area = false;
        ui_state.drag_origin = None;
        ui_state.drag_current = None;
    }

    ui_state.poll_voice_transcript();

    // Intercept viewport screenshot reply if a box capture was requested on the previous frame.
    if let Some(region_rect) = ui_state.pending_capture_region {
        let captured = ctx.input(|i| {
            i.events.iter().find_map(|ev| {
                if let egui::Event::Screenshot { image, .. } = ev {
                    let rgba: Vec<u8> = image.pixels.iter().flat_map(|c| c.to_array()).collect();
                    Some((image.width() as u32, image.height() as u32, rgba))
                } else {
                    None
                }
            })
        });
        if let Some((w, h, rgba)) = captured {
            ui_state.pending_capture_region = None;
            let scale = ctx.pixels_per_point();
            if let Ok(frame) = CapturedFrame::from_rgba(w, h, scale, rgba) {
                let region = SelectionRegion::new(
                    region_rect.min.x,
                    region_rect.min.y,
                    region_rect.width(),
                    region_rect.height(),
                    scale,
                );
                if ui_state.watching {
                    let base_dir = ui_state
                        .watch_keyframe_dir
                        .clone()
                        .unwrap_or_else(|| std::env::temp_dir().join("wingwalk-watch"));
                    if let Ok(mut g) = ui_state.watch_observer.0.lock()
                        && let Some(ref mut obs) = *g
                    {
                        let session_dir = base_dir.join(obs.session().session_id());
                        let _ = std::fs::create_dir_all(&session_dir);
                        let stem = format!("box-{}", crate::crypto::random_hex(8));
                        if let Ok(att) = frame.crop_and_annotate(region, &session_dir, &stem) {
                            let t_ms = obs.elapsed_ms();
                            obs.session_mut().record_region_highlight(
                                t_ms,
                                region_rect.min.x,
                                region_rect.min.y,
                                region_rect.width(),
                                region_rect.height(),
                                Some(att),
                                None,
                                None,
                            );
                        }
                    }
                } else if let Ok(out_dir) = crate::sandbox::private_capture_dir() {
                    let nonce = CAPTURE_NONCE.fetch_add(1, Ordering::Relaxed);
                    let stem = format!("area-{}", crate::crypto::random_hex(12));
                    if let Ok(att) = frame.crop_and_annotate(region, &out_dir, &stem) {
                        prune_old_captures(&out_dir, 24);
                        let elem_id = format!("visual:region:{nonce}");
                        let subject = CalloutSubject::visual_region(
                            elem_id,
                            "Selected Screen Area",
                            "User drew a marquee box around this UI region for inspection & repair.",
                            att,
                        );
                        ui_state.active_subject = Some(subject);
                        ui_state.anchor_rect = Some(region_rect);
                        ui_state.awaiting_user_description = true;
                        ui_state.area_prompt_draft.clear();
                        if ui_state.show_launcher_bubble {
                            ui_state.bubble_open = true;
                            ui_state.active_tab = DockTab::Chat;
                        }
                    }
                }
            }
        }
    } else if ui_state.watching
        && let Some(label) = ui_state.pending_watch_keyframe.clone()
    {
        let captured = ctx.input(|i| {
            i.events.iter().find_map(|ev| {
                if let egui::Event::Screenshot { image, .. } = ev {
                    let rgba: Vec<u8> = image.pixels.iter().flat_map(|c| c.to_array()).collect();
                    Some((image.width() as u32, image.height() as u32, rgba))
                } else {
                    None
                }
            })
        });
        if let Some((w, h, rgba)) = captured {
            ui_state.pending_watch_keyframe = None;
            let out_dir = ui_state
                .watch_keyframe_dir
                .clone()
                .unwrap_or_else(|| std::env::temp_dir().join("wingwalk-watch"));
            if let Ok(mut g) = ui_state.watch_observer.0.lock()
                && let Some(ref mut obs) = *g
            {
                obs.record_screenshot_frame(&label, w, h, rgba, &out_dir);
            }
        }
    }

    if ui_state.watching && !ui_state.selecting_area {
        let events_snapshot = runtime.recent_events();
        let req_kf = if let Ok(mut g) = ui_state.watch_observer.0.lock()
            && let Some(ref mut obs) = *g
        {
            obs.observe_frame(ctx, ui_state.watch_pill_rect, app_context, &events_snapshot)
        } else {
            None
        };
        if let Some(label) = req_kf
            && ui_state.pending_capture_region.is_none()
            && ui_state.pending_watch_keyframe.is_none()
        {
            ui_state.pending_watch_keyframe = Some(label);
            ctx.send_viewport_cmd(ViewportCommand::Screenshot(egui::UserData::default()));
        }
        render_watch_recording_pill(ctx, ui_state);
        return;
    }

    if ui_state.selecting_area || ui_state.preview_selection_rect.is_some() {
        render_select_area_overlay(ctx, ui_state);
        return;
    }

    let clicked = ctx.data_mut(|d| {
        let mut q = d
            .get_temp::<FrameQueue>(frame_queue_id())
            .unwrap_or_default();
        let taken = q.clicked.take();
        if let Some(ref active) = ui_state.active_subject {
            let canon_id = runtime.canonicalize(active.clone()).element_id;
            if let Some(anchor) = q.anchors.get(&canon_id) {
                ui_state.anchor_rect = Some(*anchor);
            }
        }
        d.insert_temp(frame_queue_id(), q);
        taken
    });

    if let Some((rect, subject)) = clicked {
        let same_open = ui_state
            .active_subject
            .as_ref()
            .is_some_and(|s| s.element_id == subject.element_id);
        if same_open {
            ui_state.close();
        } else {
            ui_state.active_subject = Some(subject.clone());
            ui_state.anchor_rect = Some(rect);
            ui_state.awaiting_user_description = false;
            ui_state.murderboard_override_ack = false;
            if ui_state.show_launcher_bubble {
                ui_state.bubble_open = true;
                ui_state.active_tab = DockTab::Chat;
            }
            runtime.request_explain_with_options(
                subject,
                ui_state.routing.clone(),
                ui_state.deliberation_mode,
                ui_state.selected_seat_ids.clone(),
                None,
                None,
                app_context.clone(),
                false,
            );
        }
    }

    let bg_tasks = runtime.background_tasks();
    if ui_state.show_launcher_bubble {
        render_launcher_bubble(ctx, runtime, ui_state, &bg_tasks, app_context);
    } else {
        if let Some(active) = ui_state.active_subject.clone() {
            render_callout_bubble(ctx, runtime, ui_state, &active, &bg_tasks, app_context);
        }
        render_background_pill(ctx, runtime, ui_state, &bg_tasks);
    }
}

fn render_select_area_overlay(ctx: &egui::Context, ui_state: &mut CalloutUiState) {
    let pal = OverlayPalette::from_ctx(ctx);
    let screen = ctx.screen_rect();
    let scale = ctx.pixels_per_point();

    egui::Area::new(Id::new("wingwalk_select_area_layer"))
        .fixed_pos(screen.min)
        .movable(false)
        .order(Order::Foreground)
        .show(ctx, |ui| {
            let _ = ui.allocate_rect(screen, Sense::drag());

            if ui_state.preview_selection_rect.is_none() {
                let (pressed, down, released, pos) = ctx.input(|i| {
                    (
                        i.pointer.primary_pressed(),
                        i.pointer.primary_down(),
                        i.pointer.primary_released(),
                        i.pointer.interact_pos().or_else(|| i.pointer.latest_pos()),
                    )
                });
                if pressed {
                    ui_state.drag_origin = pos;
                    ui_state.drag_current = pos;
                } else if down
                    && ui_state.drag_origin.is_some()
                    && let Some(p) = pos
                {
                    ui_state.drag_current = Some(p);
                } else if released && ui_state.drag_origin.is_some() {
                    if let Some(p) = pos {
                        ui_state.drag_current = Some(p);
                    }
                    if let (Some(a), Some(b)) = (ui_state.drag_origin, ui_state.drag_current) {
                        let rect = Rect::from_two_pos(a, b).intersect(screen);
                        if rect.width() >= 12.0 && rect.height() >= 12.0 {
                            ui_state.pending_capture_region = Some(rect);
                            ui_state.selecting_area = false;
                            ui_state.drag_origin = None;
                            ui_state.drag_current = None;
                            ctx.send_viewport_cmd(ViewportCommand::Screenshot(
                                egui::UserData::default(),
                            ));
                            return;
                        }
                    }
                    ui_state.drag_origin = None;
                    ui_state.drag_current = None;
                }
            }

            let active_rect = ui_state.preview_selection_rect.or_else(|| {
                match (ui_state.drag_origin, ui_state.drag_current) {
                    (Some(a), Some(b)) => Some(Rect::from_two_pos(a, b).intersect(screen)),
                    _ => None,
                }
            });

            let p = ui.painter();
            let scrim = Color32::from_rgba_unmultiplied(8, 11, 18, 145);

            if let Some(sel) = active_rect {
                // Draw 4 surrounding scrim rects so the selected box itself remains 100% bright & crisp.
                let top = Rect::from_min_max(screen.min, Pos2::new(screen.max.x, sel.min.y));
                let bottom = Rect::from_min_max(Pos2::new(screen.min.x, sel.max.y), screen.max);
                let left = Rect::from_min_max(
                    Pos2::new(screen.min.x, sel.min.y),
                    Pos2::new(sel.min.x, sel.max.y),
                );
                let right = Rect::from_min_max(
                    Pos2::new(sel.max.x, sel.min.y),
                    Pos2::new(screen.max.x, sel.max.y),
                );
                for quad in [top, bottom, left, right] {
                    if quad.width() > 0.0 && quad.height() > 0.0 {
                        p.rect_filled(quad, CornerRadius::ZERO, scrim);
                    }
                }

                // Glowing amber box + corner handles
                p.rect_stroke(
                    sel,
                    CornerRadius::same(4),
                    Stroke::new(2.2, pal.amber),
                    StrokeKind::Outside,
                );
                for corner in [
                    sel.left_top(),
                    sel.right_top(),
                    sel.left_bottom(),
                    sel.right_bottom(),
                ] {
                    p.circle_filled(corner, 5.0, pal.amber);
                }

                let px_w = (sel.width() * scale).round() as u32;
                let px_h = (sel.height() * scale).round() as u32;
                let dim_text = format!(
                    "{}×{} pt · {px_w}×{px_h} px @ {scale:.1}x Retina",
                    sel.width().round() as u32,
                    sel.height().round() as u32
                );
                let badge_pos = Pos2::new(
                    sel.left()
                        .clamp(screen.left() + 12.0, screen.right() - 282.0),
                    (sel.bottom() + 10.0).min(screen.bottom() - 36.0),
                );
                let badge_rect = Rect::from_min_size(badge_pos, Vec2::new(268.0, 26.0));
                p.rect_filled(
                    badge_rect,
                    CornerRadius::same(8),
                    Color32::from_rgb(15, 20, 30),
                );
                p.rect_stroke(
                    badge_rect,
                    CornerRadius::same(8),
                    Stroke::new(1.1, pal.amber),
                    StrokeKind::Inside,
                );
                p.text(
                    badge_rect.center(),
                    Align2::CENTER_CENTER,
                    dim_text,
                    egui::FontId::monospace(11.0),
                    pal.amber,
                );
            } else {
                p.rect_filled(screen, CornerRadius::ZERO, scrim);
            }
        });

    // Top instruction banner
    egui::Area::new(Id::new("wingwalk_select_banner"))
        .anchor(Align2::CENTER_TOP, Vec2::new(0.0, 18.0))
        .order(Order::Tooltip)
        .show(ctx, |ui| {
            Frame::new()
                .fill(Color32::from_rgb(17, 22, 34))
                .stroke(Stroke::new(1.3, pal.amber))
                .corner_radius(CornerRadius::same(20))
                .inner_margin(Margin::symmetric(16, 8))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new("WINGWALK SELECT AREA")
                                .size(11.5)
                                .strong()
                                .color(pal.amber),
                        );
                        ui.label(
                            egui::RichText::new(if ui_state.watching {
                                "Drag a box to attach a 2x Retina crop to your live Watch Me + voice recording · Esc to cancel"
                            } else {
                                "Drag a box around what looks wrong · Release to attach 2x Retina crop · Esc to cancel"
                            })
                            .size(12.0)
                            .color(Color32::from_rgb(236, 241, 249)),
                        );
                    });
                });
        });
}

fn render_callout_bubble(
    ctx: &egui::Context,
    runtime: &WingwalkRuntime,
    ui_state: &mut CalloutUiState,
    subject: &CalloutSubject,
    bg_tasks: &[BackgroundTaskSummary],
    app_context: &Value,
) {
    let pal = OverlayPalette::from_ctx(ctx);
    let canon = runtime.canonicalize(subject.clone());
    let session = runtime.explain_session(&canon.element_id);
    let repair = runtime.repair_progress(&canon.element_id);

    let screen = ctx.screen_rect();
    let bubble_w = 472.0_f32.min(screen.width() - 32.0);
    let anchor = ui_state
        .anchor_rect
        .unwrap_or(Rect::from_center_size(screen.center(), Vec2::splat(24.0)));
    let pos_x = (anchor.center().x - bubble_w * 0.5)
        .clamp(screen.left() + 16.0, screen.right() - bubble_w - 16.0);
    let pos_y = if anchor.bottom() + 450.0 <= screen.bottom() - 16.0 {
        anchor.bottom() + 10.0
    } else {
        (anchor.top() - 430.0).max(screen.top() + 56.0)
    };

    let mut close_clicked = false;
    let mut trigger_repair: Option<crate::subject::Diagnosis> = None;
    let mut trigger_followup: Option<String> = None;
    let mut trigger_area_inspect: Option<String> = None;
    let mut switch_to: Option<CalloutSubject> = None;

    egui::Area::new(Id::new("wingwalk_callout_popover"))
        .fixed_pos(Pos2::new(pos_x, pos_y))
        .order(Order::Foreground)
        .show(ctx, |ui| {
            Frame::new()
                .fill(pal.surface)
                .stroke(Stroke::new(
                    1.3,
                    if canon.is_warning_or_error {
                        pal.amber.gamma_multiply(0.75)
                    } else {
                        pal.accent.gamma_multiply(0.65)
                    },
                ))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::same(18))
                .shadow(egui::epaint::Shadow {
                    offset: [0, 12],
                    blur: 28,
                    spread: 0,
                    color: Color32::from_black_alpha(if ctx.style().visuals.dark_mode {
                        150
                    } else {
                        48
                    }),
                })
                .show(ui, |ui| {
                    ui.set_width(bubble_w - 36.0);

                    // Header row
                    ui.horizontal(|ui| {
                        let badge_fg = if canon.is_warning_or_error {
                            pal.amber
                        } else {
                            pal.accent
                        };
                        let badge_bg = if canon.is_warning_or_error {
                            pal.amber_soft
                        } else {
                            pal.accent_soft
                        };
                        Frame::new()
                            .fill(badge_bg)
                            .stroke(Stroke::new(1.0, badge_fg.gamma_multiply(0.45)))
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(Margin::symmetric(8, 3))
                            .show(ui, |ui| {
                                ui.label(
                                    egui::RichText::new(if canon.visual.is_some() {
                                        "WINGWALK · VISION"
                                    } else if canon.is_warning_or_error {
                                        "WINGWALK · ALERT"
                                    } else {
                                        "WINGWALK · ?"
                                    })
                                    .size(10.5)
                                    .strong()
                                    .color(badge_fg),
                                );
                            });
                        ui.add_space(6.0);
                        ui.label(
                            egui::RichText::new(&canon.category)
                                .size(11.5)
                                .color(pal.muted),
                        );

                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add(
                                    egui::Button::new(
                                        egui::RichText::new("×").size(15.0).color(pal.muted),
                                    )
                                    .fill(Color32::TRANSPARENT)
                                    .stroke(Stroke::NONE),
                                )
                                .clicked()
                            {
                                close_clicked = true;
                            }
                            Frame::new()
                                .fill(pal.surface_alt)
                                .stroke(Stroke::new(1.0, pal.border))
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::symmetric(7, 2))
                                .show(ui, |ui| {
                                    ui.label(
                                        egui::RichText::new("Continues in BG")
                                            .size(10.0)
                                            .color(pal.muted),
                                    );
                                });
                        });
                    });

                    ui.add_space(8.0);
                    ui.label(
                        egui::RichText::new(&canon.title)
                            .size(16.0)
                            .strong()
                            .color(pal.text),
                    );
                    ui.label(
                        egui::RichText::new(&canon.current_value)
                            .monospace()
                            .size(11.5)
                            .color(pal.muted),
                    );

                    // Visual attachment badge when captured via Select Area
                    if let Some(ref vis) = canon.visual {
                        ui.add_space(8.0);
                        Frame::new()
                            .fill(pal.accent_soft)
                            .stroke(Stroke::new(1.0, pal.accent.gamma_multiply(0.45)))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(Margin::symmetric(10, 6))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        egui::RichText::new("2x Retina Crop Attached")
                                            .size(11.5)
                                            .strong()
                                            .color(pal.accent),
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        ui.label(
                                            egui::RichText::new(format!(
                                                "{}×{} px + Full Frame",
                                                vis.crop_width_px, vis.crop_height_px
                                            ))
                                            .monospace()
                                            .size(10.5)
                                            .color(pal.muted),
                                        );
                                    });
                                });
                            });
                    }

                    // Other active background jobs strip
                    let others: Vec<&BackgroundTaskSummary> = bg_tasks
                        .iter()
                        .filter(|t| t.canonical_id != canon.element_id && t.is_running)
                        .collect();
                    if !others.is_empty() {
                        ui.add_space(6.0);
                        ui.horizontal_wrapped(|ui| {
                            for other in others {
                                let secs = now_ms().saturating_sub(other.started_at_ms) / 1000;
                                if ui
                                    .small_button(format!("↻ {} ({secs}s)", other.subject.title))
                                    .clicked()
                                {
                                    switch_to = Some(other.subject.clone());
                                }
                            }
                        });
                    }

                    ui.add_space(10.0);
                    ui.separator();
                    ui.add_space(10.0);

                    if ui_state.awaiting_user_description && session.is_none() {
                        ui.label(
                            egui::RichText::new("Describe what you're seeing or want changed:")
                                .size(12.5)
                                .strong()
                                .color(pal.text),
                        );
                        ui.add_space(6.0);
                        ui.add(
                            egui::TextEdit::multiline(&mut ui_state.area_prompt_draft)
                                .hint_text("e.g. \"The altitude banner shows 108,240 ft instead of 33,000 ft — find why and fix it.\"")
                                .desired_rows(3)
                                .desired_width(ui.available_width()),
                        );
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            let mic_active = ui_state.dictating
                                && ui_state.voice_target == VoiceTarget::AreaPrompt;
                            if ui
                                .button(if mic_active { "■ Stop Mic" } else { "🎙 Speak" })
                                .clicked()
                            {
                                ui_state.toggle_dictation(VoiceTarget::AreaPrompt);
                            }
                            if ui
                                .add(
                                    egui::Button::new(
                                        egui::RichText::new("Inspect Box & Plan Fix")
                                            .size(12.5)
                                            .strong()
                                            .color(Color32::WHITE),
                                    )
                                    .fill(pal.accent)
                                    .corner_radius(CornerRadius::same(8))
                                    .min_size(Vec2::new(175.0, 32.0)),
                                )
                                .clicked()
                            {
                                let msg = if ui_state.area_prompt_draft.trim().is_empty() {
                                    "Inspect the boxed UI region and explain or fix any visual or data bug.".to_owned()
                                } else {
                                    ui_state.area_prompt_draft.trim().to_owned()
                                };
                                trigger_area_inspect = Some(msg);
                            }
                        });
                    } else if let Some(ref rep) = repair
                        && rep.phase != RepairPhase::Idle
                    {
                        render_repair_section(ui, pal, rep, ui_state.app_bundle_path.as_deref());
                        if rep.phase == RepairPhase::AwaitingDiffApproval {
                            if let Some(ref diff) = rep.patch_diff {
                                ui.add_space(6.0);
                                Frame::new()
                                    .fill(pal.surface_alt)
                                    .stroke(Stroke::new(1.0, pal.border))
                                    .corner_radius(CornerRadius::same(6))
                                    .inner_margin(Margin::same(8))
                                    .show(ui, |ui| {
                                        ui.label(
                                            egui::RichText::new(diff)
                                                .monospace()
                                                .size(10.0)
                                                .color(pal.text),
                                        );
                                    });
                            }
                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                if let Some(ref sha) = rep.patch_sha256
                                    && ui.button("Approve Diff & Run Tests").clicked()
                                {
                                    let _ = runtime.approve_staged_patch(&canon.element_id, sha);
                                }
                                if ui.button("Reject Patch").clicked() {
                                    let _ = runtime.reject_staged_patch(&canon.element_id);
                                }
                            });
                        }
                    } else if let Some(ref sess) = session {
                        if sess.loading {
                            let secs = now_ms().saturating_sub(sess.started_at_ms) / 1000;
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.label(
                                    egui::RichText::new(format!(
                                        "Convening council ({secs}s) — safe to close; keeps running in background…"
                                    ))
                                    .size(12.5)
                                    .color(pal.accent),
                                );
                            });
                            ctx.request_repaint_after(std::time::Duration::from_millis(200));
                        } else if let Some(ref err) = sess.error {
                            ui.label(
                                egui::RichText::new(format!("Council error: {err}"))
                                    .size(12.5)
                                    .color(pal.red),
                            );
                        } else if let Some(ref diag) = sess.diagnosis {
                            Frame::new()
                                .fill(pal.surface_alt)
                                .stroke(Stroke::new(1.0, pal.border))
                                .corner_radius(CornerRadius::same(10))
                                .inner_margin(Margin::same(12))
                                .show(ui, |ui| {
                                    ui.label(
                                        egui::RichText::new(&diag.seat_summary)
                                            .size(10.5)
                                            .strong()
                                            .color(pal.accent),
                                    );
                                    ui.add_space(3.0);
                                    ui.label(
                                        egui::RichText::new(&diag.headline)
                                            .size(13.5)
                                            .strong()
                                            .color(pal.text),
                                    );
                                    ui.add_space(5.0);
                                    ui.label(
                                        egui::RichText::new(&diag.what_happened)
                                            .size(12.0)
                                            .color(pal.muted),
                                    );
                                });

                            if !diag.seat_notes.is_empty() {
                                ui.add_space(6.0);
                                let toggle_label = if ui_state.show_council_notes {
                                    "Hide office notes".to_owned()
                                } else {
                                    format!("Show {} office notes", diag.seat_notes.len())
                                };
                                if ui.small_button(toggle_label).clicked() {
                                    ui_state.show_council_notes = !ui_state.show_council_notes;
                                }
                                if ui_state.show_council_notes {
                                    ui.add_space(6.0);
                                    for note in &diag.seat_notes {
                                        ui.horizontal_wrapped(|ui| {
                                            ui.label(
                                                egui::RichText::new(format!(
                                                    "{} ({})",
                                                    note.office, note.adapter
                                                ))
                                                .monospace()
                                                .size(11.0)
                                                .strong()
                                                .color(pal.accent),
                                            );
                                            ui.label(
                                                egui::RichText::new(&note.summary)
                                                    .size(11.5)
                                                    .color(pal.muted),
                                            );
                                        });
                                    }
                                }
                            }

                            if diag.can_fix {
                                ui.add_space(10.0);
                                Frame::new()
                                    .fill(pal.amber_soft)
                                    .stroke(Stroke::new(1.0, pal.amber.gamma_multiply(0.45)))
                                    .corner_radius(CornerRadius::same(10))
                                    .inner_margin(Margin::same(12))
                                    .show(ui, |ui| {
                                        ui.label(
                                            egui::RichText::new(format!(
                                                "Proposed Fix · {}",
                                                diag.fix_title
                                            ))
                                            .size(12.5)
                                            .strong()
                                            .color(pal.amber),
                                        );
                                        if !diag.fix_plan.is_empty() {
                                            ui.add_space(4.0);
                                            ui.label(
                                                egui::RichText::new(&diag.fix_plan)
                                                    .size(11.5)
                                                    .color(pal.text),
                                            );
                                        }
                                    });

                                ui.add_space(8.0);
                                ui.add(
                                    egui::TextEdit::singleline(&mut ui_state.repair_note_draft)
                                        .hint_text(
                                            "Optional guidance for the patcher (constraints, test cases…)",
                                        )
                                        .desired_width(ui.available_width()),
                                );

                                ui.add_space(8.0);
                                ui.horizontal(|ui| {
                                    if ui
                                        .add(
                                            egui::Button::new(
                                                egui::RichText::new("Approve Fix & Wingwalk")
                                                    .size(13.0)
                                                    .strong()
                                                    .color(Color32::WHITE),
                                            )
                                            .fill(Color32::from_rgb(217, 119, 6))
                                            .corner_radius(CornerRadius::same(8))
                                            .min_size(Vec2::new(190.0, 34.0)),
                                        )
                                        .clicked()
                                    {
                                        trigger_repair = Some(diag.clone());
                                    }

                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if diag.requires_relaunch {
                                            ui.label(
                                                egui::RichText::new("test · build · sign · relaunch")
                                                    .monospace()
                                                    .size(10.5)
                                                    .color(pal.muted),
                                            );
                                        }
                                    });
                                });
                            }

                            ui.add_space(8.0);
                            ui.horizontal(|ui| {
                                let edit = ui.add(
                                    egui::TextEdit::singleline(&mut ui_state.follow_up_draft)
                                        .hint_text("Ask a follow-up question…")
                                        .desired_width(ui.available_width() - 68.0),
                                );
                                let enter = edit.lost_focus()
                                    && ui.input(|i| i.key_pressed(egui::Key::Enter));
                                if (ui.button("Ask").clicked() || enter)
                                    && !ui_state.follow_up_draft.trim().is_empty()
                                {
                                    trigger_followup =
                                        Some(ui_state.follow_up_draft.trim().to_owned());
                                    ui_state.follow_up_draft.clear();
                                }
                            });
                        }
                    }
                });
        });

    if close_clicked {
        ui_state.close();
    } else if let Some(next) = switch_to {
        ui_state.active_subject = Some(next);
        ui_state.awaiting_user_description = false;
    } else if let Some(desc) = trigger_area_inspect {
        ui_state.awaiting_user_description = false;
        let mut updated = canon;
        updated.ui_hint = desc.clone();
        ui_state.active_subject = Some(updated.clone());
        runtime.request_explain_with_options(
            updated,
            ui_state.routing.clone(),
            ui_state.deliberation_mode,
            ui_state.selected_seat_ids.clone(),
            None,
            Some(desc),
            app_context.clone(),
            true,
        );
    } else if let Some(diag) = trigger_repair {
        let note = (!ui_state.repair_note_draft.trim().is_empty())
            .then(|| ui_state.repair_note_draft.trim().to_owned());
        ui_state.repair_note_draft.clear();
        runtime.request_repair(canon, diag, ui_state.routing.clone(), note);
    } else if let Some(prompt) = trigger_followup {
        runtime.request_explain_with_options(
            canon,
            ui_state.routing.clone(),
            ui_state.deliberation_mode,
            ui_state.selected_seat_ids.clone(),
            None,
            Some(prompt),
            app_context.clone(),
            true,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn render_repair_section(
    ui: &mut Ui,
    pal: OverlayPalette,
    rep: &crate::subject::RepairProgress,
    bundle_path: Option<&std::path::Path>,
) {
    let frac = match rep.phase {
        RepairPhase::Idle => 0.0,
        RepairPhase::DeliberatingFixPlan => 0.2,
        RepairPhase::PatchingSource => 0.45,
        RepairPhase::AwaitingDiffApproval => 0.55,
        RepairPhase::TestingAndBuilding => 0.72,
        RepairPhase::SigningAndInstalling => 0.9,
        RepairPhase::Relaunching | RepairPhase::Completed => 1.0,
        RepairPhase::Failed => 1.0,
    };
    let bar_color = match rep.phase {
        RepairPhase::Failed => pal.red,
        RepairPhase::Completed | RepairPhase::Relaunching => pal.green,
        _ => pal.amber,
    };

    ui.horizontal(|ui| {
        if rep.phase.is_active() {
            ui.spinner();
        }
        ui.label(
            egui::RichText::new(&rep.status_line)
                .size(13.0)
                .strong()
                .color(bar_color),
        );
    });
    ui.add_space(8.0);

    let (bar_rect, _) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), 8.0), Sense::hover());
    let p = ui.painter_at(bar_rect);
    p.rect_filled(
        bar_rect,
        CornerRadius::same(4),
        pal.border.gamma_multiply(0.6),
    );
    let mut fill = bar_rect;
    fill.set_width(bar_rect.width() * frac);
    p.rect_filled(fill, CornerRadius::same(4), bar_color);

    if !rep.files_modified.is_empty() {
        ui.add_space(10.0);
        Frame::new()
            .fill(pal.surface_alt)
            .stroke(Stroke::new(1.0, pal.border))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::same(10))
            .show(ui, |ui| {
                ui.label(
                    egui::RichText::new("Modified Files & Gate Status")
                        .size(11.5)
                        .strong()
                        .color(pal.text),
                );
                ui.add_space(4.0);
                for file in &rep.files_modified {
                    ui.label(
                        egui::RichText::new(format!("• {file}"))
                            .monospace()
                            .size(11.5)
                            .color(pal.green),
                    );
                }
                if let Some(ref note) = rep.verification_note {
                    ui.add_space(4.0);
                    ui.label(
                        egui::RichText::new(format!("PASS · {note}"))
                            .size(11.5)
                            .color(pal.green),
                    );
                }
            });
    }

    if !rep.security_warnings.is_empty() {
        ui.add_space(8.0);
        Frame::new()
            .fill(pal.amber_soft)
            .stroke(Stroke::new(1.0, pal.amber))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::same(8))
            .show(ui, |ui| {
                ui.label(
                    egui::RichText::new("Diff Security Warnings")
                        .size(11.0)
                        .strong()
                        .color(pal.amber),
                );
                for warn in &rep.security_warnings {
                    ui.label(
                        egui::RichText::new(format!("• {warn}"))
                            .size(10.5)
                            .color(pal.text),
                    );
                }
            });
    }

    if let Some(ref summary) = rep.summary {
        ui.add_space(8.0);
        ui.label(egui::RichText::new(summary).size(12.0).color(pal.text));
    }

    if let Some(ref err) = rep.error {
        ui.add_space(8.0);
        ui.label(egui::RichText::new(err).size(12.0).color(pal.red));
    }

    if let Some(ref status) = rep.deploy_status {
        ui.add_space(6.0);
        ui.label(egui::RichText::new(status).size(11.5).color(pal.green));
    }

    if rep.phase == RepairPhase::Completed
        && ui.button("Relaunch Now").clicked()
        && relaunch_current_app(bundle_path).is_ok()
    {
        std::process::exit(0);
    }

    if rep.phase.is_active() {
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(200));
    }
}

/// Renders the persistent Intercom-style customer-service launcher FAB and expandable 3-tab
/// workbench drawer (`Chat` / `Jobs` / `Settings`).
pub fn render_launcher_bubble(
    ctx: &egui::Context,
    runtime: &WingwalkRuntime,
    ui_state: &mut CalloutUiState,
    bg_tasks: &[BackgroundTaskSummary],
    app_context: &Value,
) {
    let pal = OverlayPalette::from_ctx(ctx);
    let screen = ctx.screen_rect();
    let running_count = bg_tasks.iter().filter(|t| t.is_running).count();
    let error_count = bg_tasks.iter().filter(|t| t.is_error).count();

    let (align, offset) = match ui_state.dock_corner {
        DockCorner::BottomRight => (Align2::RIGHT_BOTTOM, Vec2::new(-18.0, -18.0)),
        DockCorner::BottomLeft => (Align2::LEFT_BOTTOM, Vec2::new(18.0, -18.0)),
        DockCorner::TopRight => (Align2::RIGHT_TOP, Vec2::new(-18.0, 18.0)),
        DockCorner::TopLeft => (Align2::LEFT_TOP, Vec2::new(18.0, 18.0)),
    };

    // Collapsed/Persistent FAB pill
    let (fab_fg, fab_bg, fab_border) = if error_count > 0 {
        (pal.red, pal.red_soft, pal.red)
    } else if running_count > 0 {
        (pal.amber, pal.surface, pal.amber)
    } else if let Some(first) = bg_tasks.first() {
        let _ = first;
        (pal.green, pal.surface, pal.green.gamma_multiply(0.8))
    } else {
        (pal.accent, pal.surface, pal.accent.gamma_multiply(0.7))
    };

    let fab_text = if ui_state.bubble_open {
        format!("× {}", ui_state.bubble_label)
    } else if running_count > 0 {
        let secs = bg_tasks
            .iter()
            .find(|t| t.is_running)
            .map_or(0, |t| now_ms().saturating_sub(t.started_at_ms) / 1000);
        format!(
            "{} · {running_count} active ({secs}s)",
            ui_state.bubble_label
        )
    } else if !bg_tasks.is_empty() {
        format!("{} · Ready ({})", ui_state.bubble_label, bg_tasks.len())
    } else {
        format!("✦ {}", ui_state.bubble_label)
    };

    egui::Area::new(Id::new("wingwalk_launcher_fab"))
        .anchor(align, offset)
        .order(Order::Foreground)
        .show(ctx, |ui| {
            let resp = ui.add(
                egui::Button::new(
                    egui::RichText::new(fab_text)
                        .size(12.5)
                        .strong()
                        .color(fab_fg),
                )
                .fill(fab_bg)
                .stroke(Stroke::new(1.4, fab_border))
                .corner_radius(CornerRadius::same(20))
                .min_size(Vec2::new(112.0, 36.0)),
            );
            if resp.clicked() {
                ui_state.bubble_open = !ui_state.bubble_open;
            }
        });

    if running_count > 0 {
        ctx.request_repaint_after(std::time::Duration::from_millis(250));
    }

    if !ui_state.bubble_open {
        return;
    }

    let drawer_w = 452.0_f32.min((screen.width() - 32.0).max(280.0));
    let drawer_max_h = (screen.height() - 92.0).max(260.0);
    let drawer_offset = match ui_state.dock_corner {
        DockCorner::BottomRight => Vec2::new(-18.0, -64.0),
        DockCorner::BottomLeft => Vec2::new(18.0, -64.0),
        DockCorner::TopRight => Vec2::new(-18.0, 64.0),
        DockCorner::TopLeft => Vec2::new(18.0, 64.0),
    };

    egui::Area::new(Id::new("wingwalk_launcher_drawer"))
        .anchor(align, drawer_offset)
        .order(Order::Foreground)
        .show(ctx, |ui| {
            Frame::new()
                .fill(pal.surface)
                .stroke(Stroke::new(1.3, pal.border))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::same(14))
                .shadow(egui::epaint::Shadow {
                    offset: [0, 10],
                    blur: 24,
                    spread: 0,
                    color: Color32::from_black_alpha(if ctx.style().visuals.dark_mode {
                        150
                    } else {
                        48
                    }),
                })
                .show(ui, |ui| {
                    ui.set_width(drawer_w - 28.0);
                    ui.set_max_height(drawer_max_h);

                    // Header bar
                    let seats = runtime.available_seats();
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new("WINGWALK")
                                .size(12.5)
                                .strong()
                                .color(pal.accent),
                        );
                        ui.label(
                            egui::RichText::new(format!("· {} CLI(s)", seats.len()))
                                .size(11.5)
                                .color(pal.muted),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.small_button("×").clicked() {
                                ui_state.bubble_open = false;
                            }
                            if ui.small_button("Select Area").clicked() {
                                ui_state.bubble_open = false;
                                ui_state.toggle_select_area();
                            }
                            if ui.small_button("● Watch Me").clicked() {
                                ui_state.start_watch(
                                    ctx,
                                    runtime,
                                    "App",
                                    ui_state.voice_config.enabled,
                                );
                            }
                        });
                    });

                    ui.add_space(6.0);
                    // Tabs
                    ui.horizontal(|ui| {
                        for (tab, label) in [
                            (DockTab::Chat, "Chat & Fix"),
                            (DockTab::Jobs, "Jobs"),
                            (DockTab::Settings, "Settings"),
                        ] {
                            let active = ui_state.active_tab == tab;
                            let btn = egui::Button::new(
                                egui::RichText::new(label)
                                    .size(11.5)
                                    .strong()
                                    .color(if active { Color32::WHITE } else { pal.muted }),
                            )
                            .fill(if active { pal.accent } else { pal.surface_alt })
                            .corner_radius(CornerRadius::same(8));
                            if ui.add(btn).clicked() {
                                ui_state.active_tab = tab;
                            }
                        }
                    });
                    ui.add_space(6.0);
                    ui.separator();
                    ui.add_space(6.0);

                    egui::ScrollArea::vertical()
                        .max_height((drawer_max_h - 110.0).max(160.0))
                        .show(ui, |ui| match ui_state.active_tab {
                            DockTab::Chat => {
                                render_seat_and_mode_controls(ui, pal, &seats, ui_state);
                                ui.add_space(8.0);

                                // Quick Ask App strip with inline Microphone dictation
                                ui.horizontal(|ui| {
                                    let edit = ui.add(
                                        egui::TextEdit::singleline(&mut ui_state.ask_app_draft)
                                            .hint_text("Ask or speak any bug in this app…")
                                            .desired_width((ui.available_width() - 122.0).max(110.0)),
                                    );
                                    let mic_active = ui_state.dictating
                                        && ui_state.voice_target == VoiceTarget::AskApp;
                                    let mic_btn = ui
                                        .add(
                                            egui::Button::new(
                                                egui::RichText::new(if mic_active { "■" } else { "🎙" })
                                                    .size(12.0)
                                                    .color(if mic_active {
                                                        pal.red
                                                    } else {
                                                        pal.text
                                                    }),
                                            )
                                            .fill(if mic_active {
                                                pal.red_soft
                                            } else {
                                                pal.surface_alt
                                            })
                                            .stroke(Stroke::new(
                                                1.0,
                                                if mic_active { pal.red } else { pal.border },
                                            ))
                                            .corner_radius(CornerRadius::same(6)),
                                        )
                                        .on_hover_text("Explain it in your own words via microphone");
                                    if mic_btn.clicked() {
                                        ui_state.toggle_dictation(VoiceTarget::AskApp);
                                    }

                                    let enter = edit.lost_focus()
                                        && ui.input(|i| i.key_pressed(egui::Key::Enter));
                                    if (ui.button("Ask App").clicked() || enter)
                                        && !ui_state.ask_app_draft.trim().is_empty()
                                    {
                                        let prompt = ui_state.ask_app_draft.trim().to_owned();
                                        ui_state.ask_app_draft.clear();
                                        let subj = CalloutSubject::alert(
                                            "app:freeform",
                                            "App Diagnostic",
                                            "Workbench",
                                            "Live App Inspection",
                                            prompt.clone(),
                                        );
                                        ui_state.active_subject = Some(subj.clone());
                                        ui_state.awaiting_user_description = false;
                                        ui_state.murderboard_override_ack = false;
                                        runtime.request_explain_with_options(
                                            subj,
                                            ui_state.routing.clone(),
                                            ui_state.deliberation_mode,
                                            ui_state.selected_seat_ids.clone(),
                                            None,
                                            Some(prompt),
                                            app_context.clone(),
                                            true,
                                        );
                                    }
                                });

                                if ui_state.dictating
                                    && let Some(m) = ui_state.live_voice_metrics()
                                {
                                    ui.add_space(4.0);
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            egui::RichText::new("● Listening")
                                                .size(11.0)
                                                .strong()
                                                .color(pal.red),
                                        );
                                        render_waveform_bars(ui, pal, &m, 180.0, 18.0);
                                    });
                                    ctx.request_repaint_after(std::time::Duration::from_millis(60));
                                } else if ui_state.voice_transcribing.load(Ordering::Relaxed)
                                    && ui_state.pending_watch_bundle.is_none()
                                {
                                    ui.add_space(4.0);
                                    ui.horizontal(|ui| {
                                        ui.spinner();
                                        ui.label(
                                            egui::RichText::new("Transcribing speech locally…")
                                                .size(11.0)
                                                .color(pal.accent),
                                        );
                                    });
                                    ctx.request_repaint_after(std::time::Duration::from_millis(80));
                                } else if let Some(ref note) = ui_state.voice_status_note
                                    && ui_state.pending_watch_bundle.is_none()
                                {
                                    ui.add_space(3.0);
                                    ui.label(
                                        egui::RichText::new(note)
                                            .size(10.5)
                                            .color(pal.muted),
                                    );
                                }

                                if ui_state.pending_watch_bundle.is_some() {
                                    ui.add_space(8.0);
                                    render_watch_review_card(
                                        ctx,
                                        ui,
                                        pal,
                                        runtime,
                                        ui_state,
                                        app_context,
                                    );
                                }

                                ui.add_space(8.0);
                                if let Some(active) = ui_state.active_subject.clone() {
                                    render_launcher_subject_section(
                                        ctx,
                                        ui,
                                        pal,
                                        runtime,
                                        ui_state,
                                        &active,
                                        app_context,
                                    );
                                } else if ui_state.pending_watch_bundle.is_none() {
                                    ui.label(
                                        egui::RichText::new(
                                            "Click `● Watch Me` (Cmd/Ctrl+Shift+R) to record actions + voice, `Select Area` (Cmd/Ctrl+Shift+S), or type/speak above.",
                                        )
                                        .size(11.5)
                                        .color(pal.muted),
                                    );
                                }
                            }
                            DockTab::Jobs => {
                                let sessions = runtime.all_sessions();
                                if sessions.is_empty() {
                                    ui.label(
                                        egui::RichText::new("No sessions recorded yet.")
                                            .size(12.0)
                                            .color(pal.muted),
                                    );
                                } else {
                                    for sess in sessions {
                                        let rep = runtime.repair_progress(&sess.canonical_id);
                                        let status = if let Some(ref r) = rep {
                                            format!("{:?}", r.phase)
                                        } else if sess.loading {
                                            "Running".to_owned()
                                        } else if sess.error.is_some() {
                                            "Error".to_owned()
                                        } else {
                                            "Ready".to_owned()
                                        };
                                        Frame::new()
                                            .fill(pal.surface_alt)
                                            .stroke(Stroke::new(1.0, pal.border))
                                            .corner_radius(CornerRadius::same(8))
                                            .inner_margin(Margin::same(8))
                                            .show(ui, |ui| {
                                                ui.horizontal(|ui| {
                                                    ui.label(
                                                        egui::RichText::new(&sess.subject.title)
                                                            .size(12.0)
                                                            .strong()
                                                            .color(pal.text),
                                                    );
                                                    ui.with_layout(
                                                        Layout::right_to_left(Align::Center),
                                                        |ui| {
                                                            if ui.small_button("Open").clicked() {
                                                                ui_state.active_subject =
                                                                    Some(sess.subject.clone());
                                                                ui_state.active_tab = DockTab::Chat;
                                                            }
                                                            ui.label(
                                                                egui::RichText::new(status)
                                                                    .monospace()
                                                                    .size(10.5)
                                                                    .color(pal.accent),
                                                            );
                                                        },
                                                    );
                                                });
                                            });
                                        ui.add_space(4.0);
                                    }
                                }
                            }
                            DockTab::Settings => {
                                ui.label(
                                    egui::RichText::new("Routing Mode")
                                        .size(12.0)
                                        .strong()
                                        .color(pal.text),
                                );
                                for mode in [
                                    RoutingMode::AutoTiered,
                                    RoutingMode::SingleRandomNoRepeat,
                                    RoutingMode::CouncilAll,
                                ] {
                                    let selected = ui_state.routing == mode;
                                    if ui.radio(selected, mode.label()).clicked() {
                                        ui_state.routing = mode;
                                    }
                                }
                                ui.add_space(8.0);
                                ui.label(
                                    egui::RichText::new("Active Guardrails")
                                        .size(12.0)
                                        .strong()
                                        .color(pal.text),
                                );
                                let pol = runtime.policy();
                                ui.label(
                                    egui::RichText::new(format!(
                                        "Workspace: {}\nExtensions: {}\nIsolated Worktree: {}\nGate-2 Deploy Configured: {}",
                                        pol.workspace_root.display(),
                                        pol.allowed_extensions.join(", "),
                                        pol.isolated_worktree,
                                        pol.deploy_cmd.is_some(),
                                    ))
                                    .monospace()
                                    .size(10.5)
                                    .color(pal.muted),
                                );
                            }
                        });
                });
        });
}

fn render_seat_and_mode_controls(
    ui: &mut Ui,
    pal: OverlayPalette,
    seats: &[crate::council::SeatSpec],
    ui_state: &mut CalloutUiState,
) {
    ui.horizontal_wrapped(|ui| {
        ui.label(
            egui::RichText::new("CLIs:")
                .size(11.0)
                .strong()
                .color(pal.muted),
        );
        if ui.small_button("1").clicked()
            && let Some(first) = seats.first()
        {
            ui_state.selected_seat_ids = vec![first.id.clone()];
        }
        if ui.small_button("All").clicked() {
            ui_state.selected_seat_ids.clear();
        }
        for seat in seats {
            let active = ui_state.selected_seat_ids.is_empty()
                || ui_state.selected_seat_ids.iter().any(|id| id == &seat.id);
            let label = if active {
                format!("✓ {}", seat.id)
            } else {
                seat.id.clone()
            };
            let resp = ui.add(
                egui::Button::new(egui::RichText::new(label).size(10.5).color(if active {
                    pal.accent
                } else {
                    pal.muted
                }))
                .fill(if active {
                    pal.accent_soft
                } else {
                    pal.surface_alt
                })
                .corner_radius(CornerRadius::same(6)),
            );
            if resp.clicked() {
                if ui_state.selected_seat_ids.is_empty() {
                    ui_state.selected_seat_ids = vec![seat.id.clone()];
                } else if active {
                    ui_state.selected_seat_ids.retain(|id| id != &seat.id);
                } else {
                    ui_state.selected_seat_ids.push(seat.id.clone());
                }
            }
        }
    });

    let active_count = if ui_state.selected_seat_ids.is_empty() {
        seats.len()
    } else {
        ui_state.selected_seat_ids.len()
    };

    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new("Protocol:")
                .size(11.0)
                .strong()
                .color(pal.muted),
        );
        for mode in [
            DeliberationMode::Parallel,
            DeliberationMode::Collaborate,
            DeliberationMode::Murderboard,
        ] {
            let eligible = active_count >= mode.min_seats();
            let selected = ui_state.deliberation_mode == mode;
            let btn = egui::Button::new(
                egui::RichText::new(mode.label())
                    .size(11.0)
                    .color(if selected { Color32::WHITE } else { pal.text }),
            )
            .fill(if selected {
                pal.accent
            } else {
                pal.surface_alt
            })
            .corner_radius(CornerRadius::same(6));
            let resp = ui.add_enabled(eligible, btn);
            let resp = if !eligible {
                resp.on_disabled_hover_text(format!(
                    "Select at least {} CLIs to convene {}",
                    mode.min_seats(),
                    mode.label()
                ))
            } else {
                resp
            };
            if resp.clicked() {
                ui_state.deliberation_mode = mode;
            }
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn render_launcher_subject_section(
    ctx: &egui::Context,
    ui: &mut Ui,
    pal: OverlayPalette,
    runtime: &WingwalkRuntime,
    ui_state: &mut CalloutUiState,
    subject: &CalloutSubject,
    app_context: &Value,
) {
    let canon = runtime.canonicalize(subject.clone());
    let session = runtime.explain_session(&canon.element_id);
    let repair = runtime.repair_progress(&canon.element_id);

    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new(&canon.title)
                .size(13.5)
                .strong()
                .color(pal.text),
        );
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if ui.small_button("Copy Repro").clicked() {
                let bundle = runtime.format_repro_bundle(&canon.element_id);
                ctx.copy_text(bundle);
                ui_state.repro_copied_at_ms = Some(now_ms());
            }
            if let Some(ts) = ui_state.repro_copied_at_ms
                && now_ms().saturating_sub(ts) < 2500
            {
                ui.label(egui::RichText::new("Copied!").size(10.5).color(pal.green));
            }
        });
    });

    if let Some(ref vis) = canon.visual {
        render_crop_thumbnail(ctx, ui, &vis.crop_png_path);
    }
    if let Some(ref watch) = canon.watch {
        ui.add_space(4.0);
        ui.label(
            egui::RichText::new(format!(
                "Watch Me · {:.1}s · {} events · {} anomalies",
                watch.duration_ms as f64 / 1000.0,
                watch.event_count,
                watch.anomaly_summary.len()
            ))
            .monospace()
            .size(10.5)
            .color(pal.accent),
        );
    }

    ui.add_space(6.0);
    if ui_state.awaiting_user_description && session.is_none() {
        ui.add(
            egui::TextEdit::multiline(&mut ui_state.area_prompt_draft)
                .hint_text("Describe what looks wrong inside the boxed region…")
                .desired_rows(3)
                .desired_width(ui.available_width()),
        );
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            let mic_active = ui_state.dictating && ui_state.voice_target == VoiceTarget::AreaPrompt;
            if ui
                .button(if mic_active {
                    "■ Stop Mic"
                } else {
                    "🎙 Speak"
                })
                .clicked()
            {
                ui_state.toggle_dictation(VoiceTarget::AreaPrompt);
            }
            if ui.button("Inspect Box & Plan Fix").clicked() {
                let msg = if ui_state.area_prompt_draft.trim().is_empty() {
                    "Inspect the boxed UI region and explain or fix any bug.".to_owned()
                } else {
                    ui_state.area_prompt_draft.trim().to_owned()
                };
                ui_state.awaiting_user_description = false;
                let mut updated = canon;
                updated.ui_hint = msg.clone();
                ui_state.active_subject = Some(updated.clone());
                runtime.request_explain_with_options(
                    updated,
                    ui_state.routing.clone(),
                    ui_state.deliberation_mode,
                    ui_state.selected_seat_ids.clone(),
                    None,
                    Some(msg),
                    app_context.clone(),
                    true,
                );
            }
        });
        return;
    }

    if let Some(ref rep) = repair
        && rep.phase != RepairPhase::Idle
    {
        render_repair_section(ui, pal, rep, ui_state.app_bundle_path.as_deref());
        if let Some(ref diff) = rep.patch_diff {
            ui.add_space(6.0);
            if ui
                .small_button(if ui_state.show_diff {
                    "Hide Patch Diff"
                } else {
                    "Show Patch Diff"
                })
                .clicked()
            {
                ui_state.show_diff = !ui_state.show_diff;
            }
            if ui_state.show_diff {
                Frame::new()
                    .fill(pal.surface_alt)
                    .stroke(Stroke::new(1.0, pal.border))
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(Margin::same(8))
                    .show(ui, |ui| {
                        ui.label(
                            egui::RichText::new(diff)
                                .monospace()
                                .size(10.0)
                                .color(pal.text),
                        );
                    });
            }
        }
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if rep.phase == RepairPhase::AwaitingDiffApproval {
                if let Some(ref sha) = rep.patch_sha256
                    && ui.button("Approve Diff & Run Tests").clicked()
                {
                    let _ = runtime.approve_staged_patch(&canon.element_id, sha);
                }
                if ui.button("Reject Patch").clicked() {
                    let _ = runtime.reject_staged_patch(&canon.element_id);
                }
            }
            if rep.can_revert && !rep.reverted && ui.button("Undo / Revert Patch").clicked() {
                let _ = runtime.revert_repair(&canon.element_id);
            }
            if rep.phase == RepairPhase::Completed
                && (!runtime.policy().verify_tests || rep.verified)
                && runtime.policy().deploy_cmd.is_some()
                && ui.button("Gate-2: Deploy").clicked()
            {
                let _ = runtime.request_deploy(&canon.element_id);
            }
        });
        return;
    }

    if let Some(ref sess) = session {
        if sess.loading {
            let secs = now_ms().saturating_sub(sess.started_at_ms) / 1000;
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(
                    egui::RichText::new(format!(
                        "{} Round {}/{} ({secs}s)…",
                        sess.deliberation.label(),
                        sess.current_round,
                        sess.total_rounds
                    ))
                    .size(12.0)
                    .color(pal.accent),
                );
                if ui.small_button("Cancel").clicked() {
                    runtime.cancel_job(&canon.element_id);
                }
            });
            for ls in &sess.live_seats {
                ui.label(
                    egui::RichText::new(format!(
                        "• {} [{}] R{} · {} · {} B · {}",
                        ls.seat_id, ls.office, ls.round, ls.state, ls.bytes_received, ls.last_note
                    ))
                    .monospace()
                    .size(10.0)
                    .color(pal.muted),
                );
            }
            if let Some(ref warn) = sess.idle_warning {
                Frame::new()
                    .fill(pal.amber_soft)
                    .stroke(Stroke::new(1.0, pal.amber))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(8))
                    .show(ui, |ui| {
                        ui.label(egui::RichText::new(warn).size(11.0).color(pal.amber));
                        ui.horizontal(|ui| {
                            if ui.small_button("Keep Waiting (+3m)").clicked() {
                                runtime.extend_job_wait(&canon.element_id, 180);
                            }
                            if ui.small_button("Proceed Without Seat").clicked() {
                                runtime.proceed_without_stalled(&canon.element_id);
                            }
                        });
                    });
            }
            ctx.request_repaint_after(std::time::Duration::from_millis(200));
            return;
        }

        if let Some(ref err) = sess.error {
            ui.label(
                egui::RichText::new(format!("Error: {err}"))
                    .size(12.0)
                    .color(pal.red),
            );
            return;
        }

        if let Some(ref diag) = sess.diagnosis {
            Frame::new()
                .fill(pal.surface_alt)
                .stroke(Stroke::new(1.0, pal.border))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    ui.label(
                        egui::RichText::new(&diag.seat_summary)
                            .size(10.5)
                            .strong()
                            .color(pal.accent),
                    );
                    ui.label(
                        egui::RichText::new(&diag.headline)
                            .size(13.0)
                            .strong()
                            .color(pal.text),
                    );
                    ui.label(
                        egui::RichText::new(&diag.what_happened)
                            .size(11.5)
                            .color(pal.muted),
                    );
                });

            if diag.murderboard_blocked {
                ui.add_space(6.0);
                Frame::new()
                    .fill(pal.red_soft)
                    .stroke(Stroke::new(1.0, pal.red))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(8))
                    .show(ui, |ui| {
                        ui.label(
                            egui::RichText::new("MURDERBOARD OBJECTION — PATCH BLOCKED")
                                .size(11.0)
                                .strong()
                                .color(pal.red),
                        );
                        for obj in &diag.murderboard_objections {
                            ui.label(
                                egui::RichText::new(format!(
                                    "[{}] {}: {} {}",
                                    obj.severity, obj.office, obj.summary, obj.counterexample
                                ))
                                .size(10.5)
                                .color(pal.text),
                            );
                        }
                        ui.checkbox(
                            &mut ui_state.murderboard_override_ack,
                            "Override Murderboard blocker",
                        );
                    });
            }

            if diag.can_fix {
                ui.add_space(6.0);
                ui.add(
                    egui::TextEdit::singleline(&mut ui_state.repair_note_draft)
                        .hint_text("Optional guidance for patcher…")
                        .desired_width(ui.available_width()),
                );
                ui.add_space(4.0);
                let allow_approve = !diag.murderboard_blocked || ui_state.murderboard_override_ack;
                let btn = egui::Button::new(
                    egui::RichText::new("Approve Fix & Wingwalk")
                        .size(12.5)
                        .strong()
                        .color(Color32::WHITE),
                )
                .fill(Color32::from_rgb(217, 119, 6))
                .corner_radius(CornerRadius::same(8));
                if ui.add_enabled(allow_approve, btn).clicked() {
                    let note = (!ui_state.repair_note_draft.trim().is_empty())
                        .then(|| ui_state.repair_note_draft.trim().to_owned());
                    ui_state.repair_note_draft.clear();
                    runtime.request_repair_with_override(
                        canon.clone(),
                        diag.clone(),
                        ui_state.routing.clone(),
                        note,
                        ui_state.murderboard_override_ack,
                    );
                }
            }

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                let edit = ui.add(
                    egui::TextEdit::singleline(&mut ui_state.follow_up_draft)
                        .hint_text("Ask a follow-up…")
                        .desired_width((ui.available_width() - 56.0).max(100.0)),
                );
                let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if (ui.button("Ask").clicked() || enter)
                    && !ui_state.follow_up_draft.trim().is_empty()
                {
                    let prompt = ui_state.follow_up_draft.trim().to_owned();
                    ui_state.follow_up_draft.clear();
                    runtime.request_explain_with_options(
                        canon,
                        ui_state.routing.clone(),
                        ui_state.deliberation_mode,
                        ui_state.selected_seat_ids.clone(),
                        None,
                        Some(prompt),
                        app_context.clone(),
                        true,
                    );
                }
            });
        }
    }
}

fn render_crop_thumbnail(ctx: &egui::Context, ui: &mut Ui, path: &std::path::Path) {
    if !path.is_file() {
        return;
    }
    let tex_cache_id = Id::new("wingwalk_crop_tex_cache");
    let cached: Option<(std::path::PathBuf, egui::TextureHandle)> =
        ctx.data(|d| d.get_temp(tex_cache_id));
    let tex = if let Some((cached_path, handle)) = cached
        && cached_path == path
    {
        Some(handle)
    } else if let Ok(img) = image::open(path) {
        let rgba = img.to_rgba8();
        let size = [rgba.width() as usize, rgba.height() as usize];
        let color_img = egui::ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
        let handle = ctx.load_texture(
            "wingwalk_crop_thumb",
            color_img,
            egui::TextureOptions::LINEAR,
        );
        ctx.data_mut(|d| d.insert_temp(tex_cache_id, (path.to_path_buf(), handle.clone())));
        Some(handle)
    } else {
        None
    };

    if let Some(handle) = tex {
        let sz = handle.size_vec2();
        let max_w = ui.available_width().clamp(80.0, 380.0);
        let max_h = 110.0_f32;
        let scale = (max_w / sz.x.max(1.0)).min(max_h / sz.y.max(1.0)).min(1.0);
        ui.add_space(6.0);
        ui.image(egui::load::SizedTexture::new(handle.id(), sz * scale));
    }
}

fn render_background_pill(
    ctx: &egui::Context,
    runtime: &WingwalkRuntime,
    ui_state: &mut CalloutUiState,
    bg_tasks: &[BackgroundTaskSummary],
) {
    let active_id = ui_state
        .active_subject
        .as_ref()
        .map(|s| runtime.canonicalize(s.clone()).element_id);

    let visible: Vec<&BackgroundTaskSummary> = bg_tasks
        .iter()
        .filter(|t| active_id.as_deref() != Some(t.canonical_id.as_str()))
        .collect();
    if visible.is_empty() {
        return;
    }

    let pal = OverlayPalette::from_ctx(ctx);
    let first = visible[0];
    let secs = now_ms().saturating_sub(first.started_at_ms) / 1000;
    let running_count = visible.iter().filter(|t| t.is_running).count();

    let (fg, bg, border) = if first.is_error {
        (pal.red, pal.red_soft, pal.red)
    } else if running_count > 0 {
        (pal.amber, pal.surface, pal.amber.gamma_multiply(0.75))
    } else {
        (pal.green, pal.surface, pal.green.gamma_multiply(0.75))
    };

    let text = if running_count > 0 {
        format!(
            "{} · {} running ({secs}s) · Click to inspect",
            first.subject.title, running_count
        )
    } else {
        format!(
            "{} · Ready ({secs}s) · Click to inspect",
            first.subject.title
        )
    };

    egui::Area::new(Id::new("wingwalk_bg_pill"))
        .anchor(Align2::RIGHT_BOTTOM, Vec2::new(-20.0, -20.0))
        .order(Order::Foreground)
        .show(ctx, |ui| {
            let resp = ui.add(
                egui::Button::new(egui::RichText::new(text).size(12.0).strong().color(fg))
                    .fill(bg)
                    .stroke(Stroke::new(1.3, border))
                    .corner_radius(CornerRadius::same(18)),
            );
            if resp.clicked() {
                ui_state.active_subject = Some(first.subject.clone());
            }
        });

    if running_count > 0 {
        ctx.request_repaint_after(std::time::Duration::from_millis(250));
    }
}

fn render_waveform_bars(
    ui: &mut Ui,
    pal: OverlayPalette,
    metrics: &LiveVoiceMetrics,
    width: f32,
    height: f32,
) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let p = ui.painter_at(rect);
    p.rect_filled(rect, CornerRadius::same(4), pal.surface_alt);
    let bars = &metrics.waveform_bars;
    let count = bars.len().min(24);
    if count == 0 {
        return;
    }
    let slice = &bars[bars.len() - count..];
    let slot_w = rect.width() / count as f32;
    let bar_w = (slot_w * 0.62).max(2.0);
    let cy = rect.center().y;
    for (idx, &lvl) in slice.iter().enumerate() {
        let h = (lvl.clamp(0.05, 1.0) * (rect.height() - 4.0)).max(2.0);
        let x = rect.left() + idx as f32 * slot_w + (slot_w - bar_w) * 0.5;
        let bar_rect = Rect::from_min_max(
            Pos2::new(x, cy - h * 0.5),
            Pos2::new(x + bar_w, cy + h * 0.5),
        );
        let col = if metrics.is_speaking {
            pal.red
        } else {
            pal.accent
        };
        p.rect_filled(bar_rect, CornerRadius::same(1), col);
    }
}

fn render_watch_recording_pill(ctx: &egui::Context, ui_state: &mut CalloutUiState) {
    let pal = OverlayPalette::from_ctx(ctx);
    let (elapsed_ms, actions, responses, boxes) = ui_state
        .watch_observer
        .0
        .lock()
        .ok()
        .and_then(|g| {
            g.as_ref().map(|obs| {
                (
                    obs.elapsed_ms(),
                    obs.session().action_count(),
                    obs.session().response_count(),
                    obs.session().box_count(),
                )
            })
        })
        .unwrap_or((0, 0, 0, 0));

    let secs_total = elapsed_ms / 1000;
    let tenths = (elapsed_ms % 1000) / 100;
    let mins = secs_total / 60;
    let secs = secs_total % 60;
    let mic_metrics = ui_state.live_voice_metrics();

    let mut toggle_mic = false;
    let mut box_capture = false;
    let mut snap_kf = false;
    let mut stop_now = false;

    let area_resp = egui::Area::new(Id::new("wingwalk_watch_pill"))
        .anchor(Align2::CENTER_TOP, Vec2::new(0.0, 14.0))
        .order(Order::Tooltip)
        .show(ctx, |ui| {
            Frame::new()
                .fill(pal.surface)
                .stroke(Stroke::new(1.5, pal.red))
                .corner_radius(CornerRadius::same(22))
                .inner_margin(Margin::symmetric(14, 7))
                .shadow(egui::epaint::Shadow {
                    offset: [0, 8],
                    blur: 20,
                    spread: 0,
                    color: Color32::from_black_alpha(120),
                })
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let pulse = ((elapsed_ms / 350) % 2) == 0;
                        ui.label(
                            egui::RichText::new(if pulse { "● REC" } else { "○ REC" })
                                .size(12.0)
                                .strong()
                                .color(pal.red),
                        );
                        let box_suffix = if boxes > 0 {
                            format!(" · {boxes} box")
                        } else {
                            String::new()
                        };
                        ui.label(
                            egui::RichText::new(format!(
                                "{mins:02}:{secs:02}.{tenths} · {actions} act · {responses} resp{box_suffix}"
                            ))
                            .monospace()
                            .size(11.5)
                            .color(pal.text),
                        );
                        if ui_state.watch_mic_enabled {
                            if let Some(ref m) = mic_metrics {
                                render_waveform_bars(ui, pal, m, 88.0, 18.0);
                            }
                            if ui.small_button("🎙 Mute").clicked() {
                                toggle_mic = true;
                            }
                        } else if ui.small_button("🎙 Mic").clicked() {
                            toggle_mic = true;
                        }
                        if ui
                            .small_button("Box")
                            .on_hover_text(
                                "Draw a bounded 2x Retina box while continuing Watch Me & mic (Cmd/Ctrl+Shift+S)",
                            )
                            .clicked()
                        {
                            box_capture = true;
                        }
                        if ui.small_button("Snap").clicked() {
                            snap_kf = true;
                        }
                        if ui
                            .add(
                                egui::Button::new(
                                    egui::RichText::new("■ Stop & Analyze")
                                        .size(11.5)
                                        .strong()
                                        .color(Color32::WHITE),
                                )
                                .fill(pal.red)
                                .corner_radius(CornerRadius::same(12)),
                            )
                            .clicked()
                        {
                            stop_now = true;
                        }
                    });
                });
        });

    ui_state.watch_pill_rect = Some(area_resp.response.rect.expand(4.0));
    ctx.request_repaint_after(std::time::Duration::from_millis(80));

    if toggle_mic {
        ui_state.toggle_watch_mic();
    } else if box_capture {
        ui_state.toggle_select_area();
    } else if snap_kf {
        ui_state.request_watch_keyframe("manual");
    } else if stop_now {
        ui_state.stop_watch();
    }
}

fn render_watch_review_card(
    ctx: &egui::Context,
    ui: &mut Ui,
    pal: OverlayPalette,
    runtime: &WingwalkRuntime,
    ui_state: &mut CalloutUiState,
    app_context: &Value,
) {
    let Some(bundle) = ui_state.pending_watch_bundle.clone() else {
        return;
    };
    let transcribing = ui_state.voice_transcribing.load(Ordering::Relaxed);
    let mut send_clicked = false;
    let mut discard_clicked = false;

    Frame::new()
        .fill(pal.surface_alt)
        .stroke(Stroke::new(1.2, pal.accent.gamma_multiply(0.7)))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new("Watch Me Recording Ready")
                        .size(12.5)
                        .strong()
                        .color(pal.accent),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.small_button("Discard").clicked() {
                        discard_clicked = true;
                    }
                });
            });
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(format!(
                    "{:.1}s · {} clicks · {} keys · {} state diffs · {:.1} fps · {} keyframes · {} boxes",
                    bundle.duration_ms as f64 / 1000.0,
                    bundle.metrics.click_count,
                    bundle.metrics.key_press_count,
                    bundle.metrics.state_diff_count,
                    bundle.metrics.avg_fps,
                    bundle.metrics.keyframe_count,
                    bundle.metrics.region_highlight_count,
                ))
                .monospace()
                .size(10.5)
                .color(pal.muted),
            );
            if let Some(vis) = bundle.visual_captures.last() {
                render_crop_thumbnail(ctx, ui, &vis.crop_png_path);
            }

            if !bundle.anomalies.is_empty() {
                ui.add_space(6.0);
                for a in bundle.anomalies.iter().take(4) {
                    let color = if a.severity == "critical" {
                        pal.red
                    } else if a.severity == "warn" {
                        pal.amber
                    } else {
                        pal.accent
                    };
                    ui.label(
                        egui::RichText::new(format!("⚠ {}: {}", a.kind.label(), a.summary))
                            .size(11.0)
                            .color(color),
                    );
                }
            }

            if transcribing {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(
                        egui::RichText::new("Transcribing your spoken explanation locally…")
                            .size(11.0)
                            .color(pal.accent),
                    );
                });
                ctx.request_repaint_after(std::time::Duration::from_millis(80));
            } else if let Some(ref warn) = bundle.stt_warning {
                ui.add_space(4.0);
                ui.label(egui::RichText::new(warn).size(10.5).color(pal.amber));
            }

            ui.add_space(6.0);
            ui.label(
                egui::RichText::new("Your spoken explanation / note:")
                    .size(11.0)
                    .strong()
                    .color(pal.text),
            );
            ui.add(
                egui::TextEdit::multiline(&mut ui_state.watch_note_draft)
                    .hint_text("Edit transcript or add extra context in your own words…")
                    .desired_rows(3)
                    .desired_width(ui.available_width()),
            );

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui
                    .add(
                        egui::Button::new(
                            egui::RichText::new("Send to AI Council")
                                .size(12.0)
                                .strong()
                                .color(Color32::WHITE),
                        )
                        .fill(pal.accent)
                        .corner_radius(CornerRadius::same(8)),
                    )
                    .clicked()
                {
                    send_clicked = true;
                }
                let mic_active =
                    ui_state.dictating && ui_state.voice_target == VoiceTarget::WatchReview;
                if ui
                    .button(if mic_active {
                        "■ Stop Mic"
                    } else {
                        "🎙 Add Voice"
                    })
                    .clicked()
                {
                    ui_state.toggle_dictation(VoiceTarget::WatchReview);
                }
                if ui
                    .small_button(if ui_state.show_watch_timeline {
                        "Hide Timeline"
                    } else {
                        "Timeline"
                    })
                    .clicked()
                {
                    ui_state.show_watch_timeline = !ui_state.show_watch_timeline;
                }
            });

            if ui_state.show_watch_timeline {
                ui.add_space(6.0);
                ui.label(
                    egui::RichText::new(bundle.render_prompt_digest(2200))
                        .monospace()
                        .size(10.0)
                        .color(pal.muted),
                );
            }
        });

    if discard_clicked {
        ui_state.pending_watch_bundle = None;
        ui_state.watch_note_draft.clear();
    } else if send_clicked {
        ui_state.submit_pending_watch(runtime, app_context);
    }
}

fn prune_old_captures(dir: &std::path::Path, keep_latest: usize) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut pngs: Vec<(std::time::SystemTime, std::path::PathBuf)> = entries
        .flatten()
        .filter_map(|e| {
            let path = e.path();
            if path.extension().and_then(|s| s.to_str()) != Some("png") {
                return None;
            }
            let modified = e
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
            Some((modified, path))
        })
        .collect();
    if pngs.len() <= keep_latest {
        return;
    }
    pngs.sort_by(|a, b| b.0.cmp(&a.0));
    for (_, path) in pngs.into_iter().skip(keep_latest) {
        let _ = std::fs::remove_file(path);
    }
}
