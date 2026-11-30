#![forbid(unsafe_code)]

//! **wingwalk** — Visual, in-app self-repairing UI callouts for native Rust apps.
//!
//! Draw a box around anything broken on screen (or click any `?` / **Explain & Fix** button) to:
//! 1. Capture a crisp 2x Retina crop + annotated full-frame PNG directly from your app (`vision`).
//! 2. Route normal `?` questions to 1 random non-repeating local AI CLI (`claude`, `codex`, `gemini`, `agy`).
//! 3. Escalate warnings, errors, and visual bug reports to a parallel 3-seat council (`Physicist · Jurist · Verifier`) with `D_3` role derangement.
//! 4. Deduplicate identical problems across UI panels and continue running in the background when dismissed.
//! 5. Apply a Principal-approved minimal Rust source patch, enforce file-extension & `cargo test` gates, rebuild, ad-hoc codesign, and relaunch mid-flight.

pub mod council;
pub mod error;
pub mod repair;
pub mod sandbox;
pub mod subject;
#[cfg(feature = "egui")]
pub mod ui;
pub mod vision;

pub use council::{
    CliAdapter, CliCouncilBackend, CliDiscovery, CouncilBackend, CouncilOffice, PatchOutcome,
    PatchRequest, SeatSpec, SimulatedBackend, assign_derangement, default_seats,
    pick_non_repeating_queue,
};
pub use error::{Error, Result};
pub use repair::{
    BackgroundTaskSummary, ExplainSession, MacOsBundleTarget, RepairPolicy, WingwalkRuntime,
    diff_modified_files, enforce_extension_policy, install_and_codesign_binary, now_ms,
    relaunch_current_app, snapshot_file_mtimes,
};
pub use sandbox::{
    EphemeralSandbox, home_dir, run_command_captured, sanitize_text, scrubbed_command,
    wrap_untrusted_json,
};
pub use subject::{
    CalloutSubject, DefaultCanonicalizer, Diagnosis, ExplainRequest, ProblemCanonicalizer,
    RepairPhase, RepairProgress, RoutingMode, RuleCanonicalizer, SeatOpinion,
};
#[cfg(feature = "vision-wgpu")]
pub use vision::{CameraOptions, HeadlessCamera, RenderConfig};
pub use vision::{CapturedFrame, SelectionRegion, VisualAttachment};
