#![forbid(unsafe_code)]

//! Studio workspace navigation state, project profiles, and immutable UI snapshots.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use wingwalk_core::config::{TargetKind, WingwalkConfig};
use wingwalk_core::migrate::migrate_v1_wingwalk_toml;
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
    pub workspace_root: PathBuf,
    pub journal_dir: PathBuf,
    pub config: WingwalkConfig,
    pub remote_host: Option<String>,
    pub execution_mode: ExecutionMode,
}

impl ProjectProfile {
    /// Creates a hardened local profile rooted at `workspace_root` with a dedicated `journal_dir`.
    ///
    /// When `<workspace_root>/wingwalk.toml` exists as a regular, non-symlink, non-group/world-writable
    /// file, it is loaded (with automatic v1->v2 normalization) so workspace repair guardrails
    /// (`allowed_extensions`, `verify_cmd`, `build_cmd`, `deploy_cmd`, `isolated_worktree`, etc.)
    /// are honored while preserving fail-closed defaults (`auto_test_in_worktree = false` when unset).
    #[must_use]
    pub fn local(
        id: impl Into<String>,
        name: impl Into<String>,
        workspace_root: impl Into<PathBuf>,
        journal_dir: impl Into<PathBuf>,
    ) -> Self {
        let ws = workspace_root.into();
        let (mut config, config_path) = load_workspace_config(&ws);
        config.wingwalk.workspace = ws.clone();
        Self {
            id: id.into(),
            name: name.into(),
            config_path,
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

fn load_workspace_config(workspace_root: &Path) -> (WingwalkConfig, Option<PathBuf>) {
    let toml_path = workspace_root.join("wingwalk.toml");
    let Ok(meta) = fs::symlink_metadata(&toml_path) else {
        return (WingwalkConfig::default(), None);
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return (WingwalkConfig::default(), None);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (meta.permissions().mode() & 0o022) != 0 {
            return (WingwalkConfig::default(), None);
        }
    }
    let Ok(raw) = fs::read_to_string(&toml_path) else {
        return (WingwalkConfig::default(), None);
    };
    // Normalize legacy v1 TOML first (stamping schema_version=2 and fail-closed defaults),
    // falling back to direct v2 parsing if needed.
    let parsed = migrate_v1_wingwalk_toml(&raw)
        .and_then(|(migrated, _)| WingwalkConfig::from_toml_str(&migrated))
        .or_else(|_| WingwalkConfig::from_toml_str(&raw));
    match parsed {
        Ok(mut cfg) => {
            cfg.wingwalk.workspace = workspace_root.to_path_buf();
            (cfg, Some(toml_path))
        }
        Err(_) => (WingwalkConfig::default(), None),
    }
}
