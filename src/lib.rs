#![forbid(unsafe_code)]

//! **wingwalk** — Visual, in-app self-repairing UI callouts for native Rust apps.
//!
//! Draw a box around anything broken on screen (or click any `?` / **Explain & Fix** button) to:
//! 1. Capture a crisp 2x Retina crop + annotated full-frame PNG directly from your app (`vision`).
//! 2. Route normal `?` questions to 1 random non-repeating local AI CLI (`claude`, `codex`, `gemini`, `agy`).
//! 3. Escalate warnings, errors, and visual bug reports to a parallel 3-seat council (`Physicist · Jurist · Verifier`) with `D_3` role derangement.
//! 4. Deduplicate identical problems across UI panels and continue running in the background when dismissed.
//! 5. Apply a Principal-approved minimal Rust source patch, enforce file-extension & `cargo test` gates, rebuild, ad-hoc codesign, and relaunch mid-flight.

#[cfg(feature = "bridge")]
pub mod bridge;
pub mod config;
pub mod council;
pub(crate) mod crypto;
pub mod error;
#[cfg(feature = "hud")]
pub mod hud;
pub mod plugin;
pub mod repair;
pub mod sandbox;
#[cfg(feature = "hud")]
pub mod studio;
pub mod subject;
#[cfg(feature = "egui")]
pub mod ui;
#[cfg(feature = "vision-video")]
pub mod video;
pub mod vision;
pub mod voice;
pub mod watch;
#[cfg(feature = "webauthn")]
pub mod webauthn;

pub use config::{
    BridgeConfig, BubbleConfig, CoreConfig, CouncilConfig, DockCorner, RepairConfig,
    SeatConfigEntry, SiteTarget, StackPreset, UserVerificationPolicy, VoiceConfig, WatchConfig,
    WebAuthnConfig, WebAuthnMode, WingwalkConfig, detect_stack, stack_defaults,
};
pub use council::{
    CliAdapter, CliCouncilBackend, CliDiscovery, CouncilBackend, CouncilOffice,
    DeliberationControl, PatchOutcome, PatchRequest, SeatSpec, SimulatedBackend,
    assign_derangement, assign_derangement_n, build_explain_prompt, build_seat_args,
    build_seat_args_for_workspace, default_seats, office_roles_for_count, pick_non_repeating_queue,
    select_active_seats, synthesize_council_diagnosis, synthesize_council_diagnosis_roles,
    synthesize_murderboard_diagnosis,
};
pub use error::{Error, Result};
pub use plugin::{WingwalkPlugin, WingwalkPluginBuilder};
pub use repair::{
    BackgroundTaskSummary, ExplainSession, MacOsBundleTarget, RepairPolicy, WingwalkRuntime,
    compute_staged_patch_digest, diff_modified_files, enforce_extension_policy,
    install_and_codesign_binary, is_blocked_sensitive_path, now_ms, relaunch_current_app,
    scan_diff_security_warnings, shell_quote_argv, snapshot_file_mtimes, verify_git_signed_head,
};
pub use sandbox::{
    EphemeralSandbox, OsSandboxMode, StreamProgress, StreamingWatchdog, build_seatbelt_profile,
    build_seatbelt_profile_with_port, build_verify_seatbelt_profile, clear_blocked_bridge_port,
    confined_ai_command, confined_build_command, create_private_dir_unique, home_dir,
    private_capture_dir, run_command_captured, run_command_streaming, sanitize_text,
    scrubbed_build_command, scrubbed_command, scrubbed_command_with_home, set_blocked_bridge_port,
    set_private_file_permissions, unique_private_capture_path, wrap_untrusted_json,
    write_private_file,
};
pub use subject::{
    AppEvent, CalloutSubject, DefaultCanonicalizer, DeliberationMode, Diagnosis, ExplainRequest,
    MurderboardObjection, MurderboardVerdict, ProblemCanonicalizer, RepairPhase, RepairProgress,
    RoutingMode, RuleCanonicalizer, SeatLiveStatus, SeatOpinion, WatchAttachment,
};
#[cfg(feature = "vision-wgpu")]
pub use vision::{CameraOptions, HeadlessCamera, RenderConfig};
pub use vision::{CapturedFrame, SelectionRegion, VisualAttachment};
pub use voice::{
    LiveVoiceMetrics, SpeechSpan, VoiceCaptureResult, VoiceRecorder, VoiceSegment,
    VoiceTranscriptResult, compute_rms_and_db, detect_speech_spans, encode_wav_pcm16,
    parse_stt_output, resample_mono_to_16k, transcribe_wav, write_wav_pcm16,
};
pub use watch::{
    AnomalyKind, DetectedAnomaly, StateFieldChange, WatchBundle, WatchEvent, WatchEventKind,
    WatchMetricsSummary, WatchSession, compute_json_diff, compute_rgba_change_ratio,
    detect_anomalies,
};
