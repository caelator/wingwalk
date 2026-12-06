#![forbid(unsafe_code)]

//! Pure declarative configuration DTOs for `wingwalk.toml`.
//!
//! Intentionally decoupled from `webauthn`, `council`, `repair`, and UI crates to prevent
//! cyclic crate dependencies.

use crate::error::{CoreError, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use wingwalk_protocol::{DeliberationMode, RoutingMode, validate_ssh_host, validate_ssh_user};

/// Current declarative configuration schema version (`wingwalk.toml`).
pub const CONFIG_SCHEMA_VERSION: u32 = 2;

const fn default_schema_version() -> u32 {
    CONFIG_SCHEMA_VERSION
}

/// Corner where the persistent launcher bubble docks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DockCorner {
    #[default]
    BottomRight,
    BottomLeft,
    TopRight,
    TopLeft,
}

/// Detected or explicitly configured workspace technology stack.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StackPreset {
    #[default]
    Auto,
    Rust,
    Node,
    Python,
    Swift,
    Go,
    Custom,
}

/// Pure serializable CLI adapter identifier (decoupled from `wingwalk-council`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CliAdapterKind {
    #[default]
    Claude,
    Codex,
    Gemini,
    Agy,
    Muse,
    #[serde(rename = "zcode")]
    ZCode,
    Grok,
    #[serde(rename = "opencode")]
    OpenCode,
    Custom(String),
}

/// Top-level `[wingwalk]` section in `wingwalk.toml`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CoreConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_surface: Option<String>,
    pub workspace: PathBuf,
    pub mode: String,
    pub routing: RoutingMode,
    pub deliberation: DeliberationMode,
    pub enabled: bool,
}

impl Default for CoreConfig {
    fn default() -> Self {
        Self {
            project_name: None,
            default_surface: None,
            workspace: PathBuf::from("."),
            mode: "auto".to_owned(),
            routing: RoutingMode::AutoTiered,
            deliberation: DeliberationMode::Parallel,
            enabled: true,
        }
    }
}

/// `[bubble]` appearance & hotkey section.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BubbleConfig {
    pub enabled: bool,
    pub corner: DockCorner,
    pub hotkey: String,
    pub label: String,
    pub accent: Option<String>,
}

impl Default for BubbleConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            corner: DockCorner::BottomRight,
            hotkey: "Cmd+Shift+S".to_owned(),
            label: "Wingwalk".to_owned(),
            accent: None,
        }
    }
}

/// `[repair]` verification, build, deploy & guardrail configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RepairConfig {
    pub preset: StackPreset,
    pub allowed_extensions: Vec<String>,
    pub verify_cmd: Option<Vec<String>>,
    pub build_cmd: Option<Vec<String>>,
    pub deploy_cmd: Option<Vec<String>>,
    pub relaunch_cmd: Option<Vec<String>>,
    pub auto_relaunch: bool,
    pub isolated_worktree: bool,
    /// Fail-closed default (`false`): never execute untrusted code before explicit human diff approval.
    pub auto_test_in_worktree: bool,
    pub require_diff_approval: bool,
    pub require_signed_head: bool,
    pub allowed_signers_path: Option<PathBuf>,
}

impl Default for RepairConfig {
    fn default() -> Self {
        Self {
            preset: StackPreset::Auto,
            allowed_extensions: Vec::new(),
            verify_cmd: None,
            build_cmd: None,
            deploy_cmd: None,
            relaunch_cmd: None,
            auto_relaunch: false,
            isolated_worktree: true,
            auto_test_in_worktree: false,
            require_diff_approval: true,
            require_signed_head: false,
            allowed_signers_path: None,
        }
    }
}

/// One `[[council.seats]]` entry in `wingwalk.toml`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SeatConfigEntry {
    pub id: String,
    pub vendor: Option<String>,
    pub adapter: CliAdapterKind,
    pub model: Option<String>,
    pub timeout_secs: Option<u64>,
    pub enabled: bool,
}

impl Default for SeatConfigEntry {
    fn default() -> Self {
        Self {
            id: "claude".to_owned(),
            vendor: None,
            adapter: CliAdapterKind::Claude,
            model: None,
            timeout_secs: None,
            enabled: true,
        }
    }
}

/// `[council]` pool, timeouts & liveness check-in settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CouncilConfig {
    pub seats: Vec<SeatConfigEntry>,
    pub default_seat_count: Option<usize>,
    pub fast_timeout_secs: u64,
    pub collaborate_timeout_secs: u64,
    pub murderboard_timeout_secs: u64,
    pub checkin_warn_secs: u64,
    pub heartbeat_secs: u64,
}

impl Default for CouncilConfig {
    fn default() -> Self {
        Self {
            seats: Vec::new(),
            default_seat_count: None,
            fast_timeout_secs: 180,
            collaborate_timeout_secs: 600,
            murderboard_timeout_secs: 900,
            checkin_warn_secs: 90,
            heartbeat_secs: 15,
        }
    }
}

/// WebAuthn enforcement level on the localhost bridge.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebAuthnMode {
    #[default]
    Off,
    GatesOnly,
    Strict,
}

/// WebAuthn `userVerification` policy for enrolled hardware/platform keys.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserVerificationPolicy {
    #[default]
    Required,
    Preferred,
    Discouraged,
}

impl UserVerificationPolicy {
    #[must_use]
    pub const fn as_webauthn_str(self) -> &'static str {
        match self {
            Self::Required => "required",
            Self::Preferred => "preferred",
            Self::Discouraged => "discouraged",
        }
    }

    #[must_use]
    pub const fn requires_uv_flag(self) -> bool {
        matches!(self, Self::Required)
    }
}

/// `[webauthn]` declarative configuration (pure data — converted into runtime policy by `wingwalk-auth`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WebAuthnConfig {
    pub mode: WebAuthnMode,
    pub user_verification: UserVerificationPolicy,
    pub require_yubikey_aaguid: bool,
    pub allowed_aaguids: Vec<String>,
    pub keys_path: Option<PathBuf>,
    pub session_ttl_secs: u64,
}

impl Default for WebAuthnConfig {
    fn default() -> Self {
        Self {
            mode: WebAuthnMode::Off,
            user_verification: UserVerificationPolicy::Required,
            require_yubikey_aaguid: false,
            allowed_aaguids: Vec::new(),
            keys_path: None,
            session_ttl_secs: 28_800,
        }
    }
}

/// `[bridge]` localhost web/webview server configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BridgeConfig {
    pub port: u16,
    pub allow_origins: Vec<String>,
    pub extension_ids: Vec<String>,
    pub token: Option<String>,
    pub allow_mutations: bool,
}

/// Target transport kind for desktop, browser, SSH, sandbox, and streamed targets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    #[default]
    Local,
    Browser,
    Ssh,
    Sandbox,
    Streamed,
}

const fn default_ssh_capture_fps() -> u8 {
    8
}

const fn default_ssh_max_width() -> u32 {
    1440
}

fn default_sandbox_runtime() -> String {
    "docker".to_owned()
}

/// SSH remote target configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SshTargetConfig {
    pub host: String,
    pub user: Option<String>,
    pub port: Option<u16>,
    pub identity_file: Option<PathBuf>,
    pub remote_workspace: String,
    pub display: Option<String>,
    #[serde(default = "default_ssh_capture_fps")]
    pub capture_fps: u8,
    #[serde(default = "default_ssh_max_width")]
    pub max_width: u32,
    pub allow_remote_input: bool,
    pub remote_log_file: Option<String>,
}

impl Default for SshTargetConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            user: None,
            port: None,
            identity_file: None,
            remote_workspace: ".".to_owned(),
            display: None,
            capture_fps: default_ssh_capture_fps(),
            max_width: default_ssh_max_width(),
            allow_remote_input: false,
            remote_log_file: None,
        }
    }
}

/// Container/sandbox target configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SandboxTargetConfig {
    #[serde(default = "default_sandbox_runtime")]
    pub runtime: String,
    pub container: String,
    pub remote_workspace: String,
}

impl Default for SandboxTargetConfig {
    fn default() -> Self {
        Self {
            runtime: default_sandbox_runtime(),
            container: String::new(),
            remote_workspace: "/workspace".to_owned(),
        }
    }
}

/// Shortcut button definition for streamed device remotes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RemoteShortcut {
    pub label: String,
    pub action: String,
    pub arg: Option<String>,
}

const fn default_streamed_max_fps() -> u8 {
    30
}

/// HTTP-streamed device/kiosk target configuration (`[sites.streamed]`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StreamedTargetConfig {
    pub frame_url: String,
    pub seq_param: Option<String>,
    pub wait_ms_param: Option<String>,
    pub seq_header: Option<String>,
    pub key_url_template: Option<String>,
    pub action_url_template: Option<String>,
    pub status_url: Option<String>,
    #[serde(default = "default_streamed_max_fps")]
    pub max_fps: u8,
    pub shortcuts: Vec<RemoteShortcut>,
}

impl Default for StreamedTargetConfig {
    fn default() -> Self {
        Self {
            frame_url: String::new(),
            seq_param: None,
            wait_ms_param: None,
            seq_header: None,
            key_url_template: None,
            action_url_template: None,
            status_url: None,
            max_fps: default_streamed_max_fps(),
            shortcuts: Vec::new(),
        }
    }
}

/// Multi-site or multi-app target entry (`[[sites]]`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SiteTarget {
    pub name: String,
    pub kind: TargetKind,
    pub origins: Vec<String>,
    pub app_names: Vec<String>,
    pub window_titles: Vec<String>,
    pub workspace: PathBuf,
    pub ssh: Option<SshTargetConfig>,
    pub sandbox: Option<SandboxTargetConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub streamed: Option<StreamedTargetConfig>,
    pub allowed_extensions: Vec<String>,
    pub verify_cmd: Option<Vec<String>>,
    pub build_cmd: Option<Vec<String>>,
    pub deploy_cmd: Option<Vec<String>>,
    pub relaunch_cmd: Option<Vec<String>>,
    pub log_file: Option<PathBuf>,
    pub isolated_worktree: bool,
    pub require_diff_approval: bool,
    pub require_signed_head: bool,
    pub allowed_signers_path: Option<PathBuf>,
}

impl Default for SiteTarget {
    fn default() -> Self {
        Self {
            name: "default".to_owned(),
            kind: TargetKind::Local,
            origins: Vec::new(),
            app_names: Vec::new(),
            window_titles: Vec::new(),
            workspace: PathBuf::from("."),
            ssh: None,
            sandbox: None,
            streamed: None,
            allowed_extensions: Vec::new(),
            verify_cmd: None,
            build_cmd: None,
            deploy_cmd: None,
            relaunch_cmd: None,
            log_file: None,
            isolated_worktree: true,
            require_diff_approval: true,
            require_signed_head: false,
            allowed_signers_path: None,
        }
    }
}

/// `[voice]` microphone capture & local speech-to-text configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VoiceConfig {
    pub enabled: bool,
    pub locale: String,
    pub stt_cmd: Option<Vec<String>>,
    pub vad_threshold_db: i32,
    pub sample_rate_hz: u32,
}

impl Default for VoiceConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            locale: "en-US".to_owned(),
            stt_cmd: None,
            vad_threshold_db: -38,
            sample_rate_hz: 16_000,
        }
    }
}

/// `[watch]` causal flight-recorder configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WatchConfig {
    pub enabled: bool,
    pub auto_keyframes: bool,
    pub max_keyframes: usize,
    pub keyframe_min_interval_ms: u64,
    pub dwell_threshold_ms: u64,
}

impl Default for WatchConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            auto_keyframes: true,
            max_keyframes: 12,
            keyframe_min_interval_ms: 750,
            dwell_threshold_ms: 400,
        }
    }
}

/// Complete declarative configuration parsed from `wingwalk.toml` (v2 schema, v1-compatible).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WingwalkConfig {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub wingwalk: CoreConfig,
    pub bubble: BubbleConfig,
    pub repair: RepairConfig,
    pub council: CouncilConfig,
    pub bridge: BridgeConfig,
    pub webauthn: WebAuthnConfig,
    pub sites: Vec<SiteTarget>,
    /// Legacy v1 `[[streamed_targets]]` entries preserved losslessly during load/migration.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub streamed_targets: Vec<StreamedTargetConfig>,
    pub voice: VoiceConfig,
    pub watch: WatchConfig,
}

impl Default for WingwalkConfig {
    fn default() -> Self {
        Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            wingwalk: CoreConfig::default(),
            bubble: BubbleConfig::default(),
            repair: RepairConfig::default(),
            council: CouncilConfig::default(),
            bridge: BridgeConfig::default(),
            webauthn: WebAuthnConfig::default(),
            sites: Vec::new(),
            streamed_targets: Vec::new(),
            voice: VoiceConfig::default(),
            watch: WatchConfig::default(),
        }
    }
}

/// Detects the stack preset present in `workspace` from standard manifest files.
#[must_use]
pub fn detect_stack(workspace: &Path) -> StackPreset {
    if workspace.join("Cargo.toml").is_file() {
        StackPreset::Rust
    } else if workspace.join("package.json").is_file() {
        StackPreset::Node
    } else if workspace.join("pyproject.toml").is_file()
        || workspace.join("requirements.txt").is_file()
    {
        StackPreset::Python
    } else if workspace.join("Package.swift").is_file() {
        StackPreset::Swift
    } else if workspace.join("go.mod").is_file() {
        StackPreset::Go
    } else {
        StackPreset::Custom
    }
}

/// Returns `(allowed_extensions, verify_cmd, build_cmd)` defaults for a [`StackPreset`].
#[must_use]
pub fn stack_defaults(
    preset: StackPreset,
) -> (Vec<String>, Option<Vec<String>>, Option<Vec<String>>) {
    match preset {
        StackPreset::Auto | StackPreset::Rust => (
            vec!["rs".into()],
            Some(vec!["cargo".into(), "test".into()]),
            Some(vec!["cargo".into(), "build".into(), "--release".into()]),
        ),
        StackPreset::Node => (
            vec![
                "ts".into(),
                "tsx".into(),
                "js".into(),
                "jsx".into(),
                "css".into(),
                "html".into(),
            ],
            Some(vec!["npm".into(), "test".into()]),
            Some(vec!["npm".into(), "run".into(), "build".into()]),
        ),
        StackPreset::Python => (vec!["py".into()], Some(vec!["pytest".into()]), None),
        StackPreset::Swift => (
            vec!["swift".into()],
            Some(vec!["swift".into(), "test".into()]),
            Some(vec!["swift".into(), "build".into()]),
        ),
        StackPreset::Go => (
            vec!["go".into()],
            Some(vec!["go".into(), "test".into(), "./...".into()]),
            Some(vec!["go".into(), "build".into(), "./...".into()]),
        ),
        StackPreset::Custom => (
            vec![
                "rs".into(),
                "ts".into(),
                "tsx".into(),
                "js".into(),
                "py".into(),
                "css".into(),
                "html".into(),
            ],
            None,
            None,
        ),
    }
}

fn validate_command_argv(label: &str, cmd: Option<&Vec<String>>) -> Result<()> {
    if let Some(argv) = cmd
        && (argv.is_empty() || argv[0].trim().is_empty())
    {
        return Err(CoreError::Config(format!(
            "`{label}` must be a non-empty [program, arg...] array"
        )));
    }
    Ok(())
}

impl WingwalkConfig {
    /// Parses and validates a TOML configuration string.
    pub fn from_toml_str(input: &str) -> Result<Self> {
        let cfg: Self = toml::from_str(input)?;
        validate_command_argv("repair.verify_cmd", cfg.repair.verify_cmd.as_ref())?;
        validate_command_argv("repair.build_cmd", cfg.repair.build_cmd.as_ref())?;
        validate_command_argv("repair.deploy_cmd", cfg.repair.deploy_cmd.as_ref())?;
        validate_command_argv("repair.relaunch_cmd", cfg.repair.relaunch_cmd.as_ref())?;
        for site in &cfg.sites {
            validate_command_argv("sites.verify_cmd", site.verify_cmd.as_ref())?;
            validate_command_argv("sites.build_cmd", site.build_cmd.as_ref())?;
            validate_command_argv("sites.deploy_cmd", site.deploy_cmd.as_ref())?;
            validate_command_argv("sites.relaunch_cmd", site.relaunch_cmd.as_ref())?;
            if let Some(ref ssh) = site.ssh {
                validate_ssh_host(&ssh.host)?;
                if let Some(ref user) = ssh.user {
                    validate_ssh_user(user)?;
                }
            }
        }
        Ok(cfg)
    }

    /// Loads a trusted `wingwalk.toml` file from disk, refusing symlinks and group/world-writable files.
    pub fn load_trusted(path: &Path) -> Result<Self> {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            return Err(CoreError::Config(format!(
                "refusing to load symlinked config: {}",
                path.display()
            )));
        }
        if !meta.is_file() {
            return Err(CoreError::Config(format!(
                "refusing non-regular config file: {}",
                path.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if (meta.permissions().mode() & 0o022) != 0 {
                return Err(CoreError::Config(format!(
                    "refusing to load group/world-writable config file: {}",
                    path.display()
                )));
            }
        }
        let body = fs::read_to_string(path)?;
        let mut cfg = Self::from_toml_str(&body)?;
        if cfg.wingwalk.workspace == Path::new(".")
            && let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            cfg.wingwalk.workspace = parent.to_path_buf();
        }
        Ok(cfg)
    }

    /// Serializes this configuration as formatted TOML.
    pub fn to_toml_pretty(&self) -> Result<String> {
        Ok(toml::to_string_pretty(self)?)
    }
}
