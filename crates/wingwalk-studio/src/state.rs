#![forbid(unsafe_code)]

//! Studio workspace navigation state, project profiles, and immutable UI snapshots.

use crate::error::{Result, StudioError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use wingwalk_core::config::{TargetKind, WingwalkConfig};
use wingwalk_egui::{ExecutionMode, SafetyChromeState, WatchSensorState};
use wingwalk_media::SurfaceTelemetry;
use wingwalk_protocol::SurfaceKind;
use wingwalk_repair::{RepoIdentity, SessionSnapshot};
use wingwalk_tokens::ThemeKind;

/// Primary 3-tab Studio information architecture (Cockpit / Threads & Diff / Project & Guardrails).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StudioTab {
    #[default]
    Cockpit,
    ThreadsAndDiff,
    ProjectAndGuardrails,
}

/// Loaded project profile managed by [`crate::StudioActor`].
#[derive(Clone, Debug)]
pub struct ProjectProfile {
    pub id: String,
    pub name: String,
    pub config_path: Option<PathBuf>,
    /// Populated when `<workspace_root>/wingwalk.toml` exists but is invalid, symlinked, or
    /// overly permissive so callers fail closed instead of silently ignoring guardrails.
    pub config_error: Option<String>,
    pub workspace_root: PathBuf,
    pub journal_dir: PathBuf,
    pub config: WingwalkConfig,
    pub remote_host: Option<String>,
    pub execution_mode: ExecutionMode,
}

impl ProjectProfile {
    pub(crate) fn widget_origins(&self) -> Arc<BTreeSet<String>> {
        Arc::new(
            self.config
                .sites
                .iter()
                .flat_map(|site| &site.origins)
                .filter_map(|raw| wingwalk_protocol::validate_web_origin(raw).ok())
                .collect(),
        )
    }

    /// Default site within each canonical project. Display names must never
    /// participate in credential or durable job identity.
    pub const LOCAL_SITE: &'static str = "default";

    /// Creates a hardened local profile rooted at `workspace_root`, failing closed with
    /// [`StudioError::InvalidProfile`] when `<workspace_root>/wingwalk.toml` exists but is a
    /// symlink, non-regular, group/world-writable, oversized, unreadable, or malformed.
    pub fn try_local(
        id: impl Into<String>,
        name: impl Into<String>,
        workspace_root: impl Into<PathBuf>,
        journal_dir: impl Into<PathBuf>,
    ) -> Result<Self> {
        let ws = workspace_root.into();
        let (mut config, config_path) = load_workspace_config_strict(&ws)?;
        config.wingwalk.workspace = ws.clone();
        Ok(Self {
            id: id.into(),
            name: name.into(),
            config_path,
            config_error: None,
            workspace_root: ws,
            journal_dir: journal_dir.into(),
            config,
            remote_host: None,
            execution_mode: ExecutionMode::Worktree,
        })
    }

    /// Creates a hardened local profile rooted at `workspace_root` with a dedicated `journal_dir`.
    ///
    /// When `<workspace_root>/wingwalk.toml` exists as a regular, non-symlink, non-group/world-writable
    /// file, it is loaded (with automatic v1->v2 normalization). If the file exists but fails
    /// validation, `config_error` is recorded so [`crate::StudioActor`] fails closed instead of
    /// silently falling back to default guardrails.
    #[must_use]
    pub fn local(
        id: impl Into<String>,
        name: impl Into<String>,
        workspace_root: impl Into<PathBuf>,
        journal_dir: impl Into<PathBuf>,
    ) -> Self {
        let ws = workspace_root.into();
        let (mut config, config_path, config_error) = match load_workspace_config_strict(&ws) {
            Ok((cfg, path)) => (cfg, path, None),
            Err(err) => (WingwalkConfig::default(), None, Some(err.to_string())),
        };
        config.wingwalk.workspace = ws.clone();
        Self {
            id: id.into(),
            name: name.into(),
            config_path,
            config_error,
            workspace_root: ws,
            journal_dir: journal_dir.into(),
            config,
            remote_host: None,
            execution_mode: ExecutionMode::Worktree,
        }
    }

    /// Derives the always-visible 4-slot [`SafetyChromeState`] for this profile.
    #[must_use]
    pub fn safety_chrome(&self) -> SafetyChromeState {
        let surface_kind = self
            .config
            .sites
            .first()
            .map(|s| match s.kind {
                TargetKind::Browser => SurfaceKind::Browser,
                TargetKind::Ssh => SurfaceKind::SshVideo,
                TargetKind::Sandbox => SurfaceKind::Sandbox,
                TargetKind::Streamed => SurfaceKind::DeviceStream,
                TargetKind::Local => SurfaceKind::LocalDesktop,
            })
            .unwrap_or(SurfaceKind::LocalDesktop);

        SafetyChromeState {
            target_label: self.name.clone(),
            surface_kind,
            execution_mode: self.execution_mode,
            remote_host: self.remote_host.clone(),
        }
    }
}

/// Immutable snapshot published lock-free via `tokio::sync::watch` so GUI render loops read
/// current Studio state in O(1) without ever calling `block_on` or contending on a `Mutex`.
#[derive(Clone, Debug)]
pub struct StudioSnapshot {
    pub(crate) widget_origins: Arc<BTreeSet<String>>,
    pub active_profile_id: String,
    pub active_profile_name: String,
    pub active_tab: StudioTab,
    pub theme: ThemeKind,
    pub safety: SafetyChromeState,
    pub watch_sensors: WatchSensorState,
    pub frame_telemetry: SurfaceTelemetry,
    pub sessions: Vec<SessionSnapshot>,
    pub repo_identity: RepoIdentity,
    pub helper_browser_running: bool,
    pub profile_switch_count: u64,
}

fn load_workspace_config_strict(
    workspace_root: &Path,
) -> Result<(WingwalkConfig, Option<PathBuf>)> {
    let toml_path = workspace_root.join("wingwalk.toml");
    match fs::symlink_metadata(&toml_path) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok((WingwalkConfig::default(), None)),
        Err(e) => Err(StudioError::InvalidProfile(format!(
            "cannot stat {}: {e}",
            toml_path.display()
        ))),
        Ok(_) => WingwalkConfig::load_trusted(&toml_path)
            .map(|config| (config, Some(toml_path.clone())))
            .map_err(|e| {
                StudioError::InvalidProfile(format!(
                    "invalid wingwalk.toml at {}: {e}",
                    toml_path.display()
                ))
            }),
    }
}
