#![forbid(unsafe_code)]

use crate::error::Result;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Host operating system classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlatformKind {
    MacOs,
    Linux,
    Windows,
    Other,
}

impl PlatformKind {
    /// Returns the compile-time target OS.
    #[must_use]
    pub const fn current() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self::MacOs
        }
        #[cfg(target_os = "linux")]
        {
            Self::Linux
        }
        #[cfg(target_os = "windows")]
        {
            Self::Windows
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        {
            Self::Other
        }
    }
}

/// Permission status reported by OS privacy/TCC preflight checks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TccPermissionState {
    Granted,
    Denied,
    #[default]
    NotDetermined,
    NotApplicable,
}

/// Consolidated OS permission readiness snapshot (screen capture, mic, speech, accessibility).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TccPreflightReport {
    pub screen_recording: TccPermissionState,
    pub microphone: TccPermissionState,
    pub speech_recognition: TccPermissionState,
    pub accessibility: TccPermissionState,
}

/// Frontmost desktop application context probed by a [`PlatformHost`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FrontmostWindowInfo {
    pub app_name: String,
    pub bundle_id: String,
    pub pid: u32,
    pub window_title: String,
    pub browser_url: Option<String>,
    pub cwd: Option<PathBuf>,
}

/// Cross-platform OS host abstraction separating macOS (`WingwalkHelper`), Linux (`xdg-desktop-portal`
/// / PipeWire), and Windows (`Windows.Graphics.Capture` / UIA) backends from core Wingwalk logic.
pub trait PlatformHost: Send + Sync {
    fn platform(&self) -> PlatformKind;
    fn preflight_permissions(&self) -> TccPreflightReport;
    fn probe_frontmost_window(&self) -> Result<FrontmostWindowInfo>;
    fn capture_fullscreen(&self, out_path: &Path) -> Result<()>;
    fn capture_interactive(&self, out_path: &Path) -> Result<()>;
}
