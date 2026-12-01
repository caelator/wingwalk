use crate::council::{CliAdapter, CliDiscovery, SeatSpec, default_seats};
use crate::repair::RepairPolicy;
use crate::subject::{DeliberationMode, RoutingMode};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// Corner where the persistent customer-service launcher bubble docks.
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

/// Top-level `[wingwalk]` section in `wingwalk.toml`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CoreConfig {
    pub workspace: PathBuf,
    /// `"auto"`, `"live"`, or `"sim"`.
    pub mode: String,
    pub routing: RoutingMode,
    pub deliberation: DeliberationMode,
    pub enabled: bool,
}

impl Default for CoreConfig {
    fn default() -> Self {
        Self {
            workspace: PathBuf::from("."),
            mode: "auto".to_owned(),
            routing: RoutingMode::AutoTiered,
            deliberation: DeliberationMode::Parallel,
            enabled: true,
        }
    }
}

/// `[bubble]` appearance & hotkey section in `wingwalk.toml`.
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
            require_diff_approval: true,
            require_signed_head: false,
            allowed_signers_path: None,
        }
    }
}

/// One `[[council.seats]]` entry in `wingwalk.toml`, allowing arbitrary `1..N` configured CLIs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SeatConfigEntry {
    pub id: String,
    pub vendor: Option<String>,
    pub adapter: CliAdapter,
    pub model: Option<String>,
    pub timeout_secs: Option<u64>,
    pub enabled: bool,
}

impl Default for SeatConfigEntry {
    fn default() -> Self {
        Self {
            id: "claude".to_owned(),
            vendor: None,
            adapter: CliAdapter::Claude,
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

/// WebAuthn `userVerification` policy for enrolled roaming hardware keys.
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

/// `[webauthn]` hardware security key (YubiKey / FIDO2) enforcement configuration.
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
            session_ttl_secs: 3600,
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

/// Multi-site or multi-app mapping (`[[sites]]`) for `wingwalk serve` and `wingwalk hud`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SiteTarget {
    pub name: String,
    pub origins: Vec<String>,
    pub app_names: Vec<String>,
    pub workspace: PathBuf,
    pub allowed_extensions: Vec<String>,
    pub verify_cmd: Option<Vec<String>>,
    pub build_cmd: Option<Vec<String>>,
    pub deploy_cmd: Option<Vec<String>>,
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
            origins: Vec::new(),
            app_names: Vec::new(),
            workspace: PathBuf::from("."),
            allowed_extensions: Vec::new(),
            verify_cmd: None,
            build_cmd: None,
            deploy_cmd: None,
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
    /// Optional custom STT command template (use `"{wav}"` placeholder for the WAV file path).
    pub stt_cmd: Option<Vec<String>>,
    /// Speech-activity detection threshold in dBFS (default `-38`).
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

/// `[watch]` "Watch Me" causal flight-recorder configuration.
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

/// Complete declarative configuration parsed from `wingwalk.toml` or synthesized via stack detection.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WingwalkConfig {
    pub wingwalk: CoreConfig,
    pub bubble: BubbleConfig,
    pub repair: RepairConfig,
    pub council: CouncilConfig,
    pub bridge: BridgeConfig,
    pub webauthn: WebAuthnConfig,
    pub sites: Vec<SiteTarget>,
    pub voice: VoiceConfig,
    pub watch: WatchConfig,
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
        return Err(Error::Config(format!(
            "`{label}` must be a non-empty [program, arg...] array"
        )));
    }
    Ok(())
}

impl WingwalkConfig {
    /// Parses a TOML configuration string into a [`WingwalkConfig`].
    pub fn from_toml_str(input: &str) -> Result<Self> {
        let cfg: Self = toml::from_str(input).map_err(|e| Error::Config(e.to_string()))?;
        validate_command_argv("repair.verify_cmd", cfg.repair.verify_cmd.as_ref())?;
        validate_command_argv("repair.build_cmd", cfg.repair.build_cmd.as_ref())?;
        validate_command_argv("repair.deploy_cmd", cfg.repair.deploy_cmd.as_ref())?;
        validate_command_argv("repair.relaunch_cmd", cfg.repair.relaunch_cmd.as_ref())?;
        for site in &cfg.sites {
            validate_command_argv("sites.verify_cmd", site.verify_cmd.as_ref())?;
            validate_command_argv("sites.build_cmd", site.build_cmd.as_ref())?;
            validate_command_argv("sites.deploy_cmd", site.deploy_cmd.as_ref())?;
        }
        Ok(cfg)
    }

    /// Loads a trusted `wingwalk.toml` file from disk after verifying it is a regular
    /// non-symlink file that is not group/world-writable.
    pub fn load_trusted(path: &Path) -> Result<Self> {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            return Err(Error::Config(format!(
                "refusing to load symlinked config: {}",
                path.display()
            )));
        }
        if !meta.is_file() {
            return Err(Error::Config(format!(
                "refusing non-regular config file: {}",
                path.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if (meta.permissions().mode() & 0o022) != 0 {
                return Err(Error::Config(format!(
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

    /// Loads an explicit `wingwalk.toml` file from disk (alias for [`Self::load_trusted`]).
    pub fn load(path: &Path) -> Result<Self> {
        Self::load_trusted(path)
    }

    /// Synthesizes safe stack defaults for `workspace` without auto-loading untrusted
    /// `<workspace>/wingwalk.toml` from the current working directory.
    ///
    /// Explicit configuration files must be loaded via [`Self::load_trusted`].
    #[must_use]
    pub fn detect_or_load(workspace: impl AsRef<Path>) -> Self {
        let ws = workspace.as_ref();
        let detected = detect_stack(ws);
        let (exts, verify_cmd, build_cmd) = stack_defaults(detected);
        Self {
            wingwalk: CoreConfig {
                workspace: ws.to_path_buf(),
                ..Default::default()
            },
            repair: RepairConfig {
                preset: detected,
                allowed_extensions: exts,
                verify_cmd,
                build_cmd,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    /// Returns true if disabled in `wingwalk.toml` or via `WINGWALK_DISABLED=1|true|yes`.
    #[must_use]
    pub fn is_disabled(&self) -> bool {
        if !self.wingwalk.enabled {
            return true;
        }
        std::env::var("WINGWALK_DISABLED")
            .ok()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
    }

    /// Serializes this configuration as formatted TOML (used by `wingwalk init`).
    pub fn to_toml_pretty(&self) -> Result<String> {
        toml::to_string_pretty(self).map_err(|e| Error::Config(e.to_string()))
    }

    /// Builds a [`RepairPolicy`] from the configured workspace, stack preset, and command runners.
    #[must_use]
    pub fn to_repair_policy(&self) -> RepairPolicy {
        let resolved_preset = match self.repair.preset {
            StackPreset::Auto => detect_stack(&self.wingwalk.workspace),
            other => other,
        };
        let (default_exts, default_verify, default_build) = stack_defaults(resolved_preset);
        let allowed = if self.repair.allowed_extensions.is_empty() {
            default_exts
        } else {
            self.repair.allowed_extensions.clone()
        };
        let verify_cmd = self.repair.verify_cmd.clone().or(default_verify);
        let build_cmd = self.repair.build_cmd.clone().or(default_build);

        let mut policy = RepairPolicy::new(&self.wingwalk.workspace);
        policy.allowed_extensions = allowed;
        policy.verify_tests = verify_cmd.is_some();
        policy.verify_cmd = verify_cmd;
        policy.build_release = build_cmd.is_some();
        policy.build_cmd = build_cmd;
        policy.deploy_cmd = self.repair.deploy_cmd.clone();
        policy.relaunch_cmd = self.repair.relaunch_cmd.clone();
        policy.auto_relaunch = self.repair.auto_relaunch;
        policy.isolated_worktree = self.repair.isolated_worktree;
        policy.require_diff_approval = self.repair.require_diff_approval;
        policy.require_signed_head = self.repair.require_signed_head;
        policy.allowed_signers_path = self.repair.allowed_signers_path.clone();
        if self.wingwalk.mode.eq_ignore_ascii_case("sim") {
            policy.execute_cargo = false;
            policy.auto_relaunch = false;
        }
        policy
    }

    /// Builds a [`RepairPolicy`] for a specific [`SiteTarget`].
    #[must_use]
    pub fn site_repair_policy(&self, site: &SiteTarget) -> RepairPolicy {
        let preset = detect_stack(&site.workspace);
        let (default_exts, default_verify, default_build) = stack_defaults(preset);
        let allowed = if site.allowed_extensions.is_empty() {
            default_exts
        } else {
            site.allowed_extensions.clone()
        };
        let verify_cmd = site.verify_cmd.clone().or(default_verify);
        let build_cmd = site.build_cmd.clone().or(default_build);

        let mut policy = RepairPolicy::new(&site.workspace);
        policy.allowed_extensions = allowed;
        policy.verify_tests = verify_cmd.is_some();
        policy.verify_cmd = verify_cmd;
        policy.build_release = build_cmd.is_some();
        policy.build_cmd = build_cmd;
        policy.deploy_cmd = site.deploy_cmd.clone();
        policy.auto_relaunch = false;
        policy.isolated_worktree = site.isolated_worktree;
        policy.require_diff_approval = site.require_diff_approval;
        policy.require_signed_head = site.require_signed_head || self.repair.require_signed_head;
        policy.allowed_signers_path = site
            .allowed_signers_path
            .clone()
            .or_else(|| self.repair.allowed_signers_path.clone());
        if self.wingwalk.mode.eq_ignore_ascii_case("sim") {
            policy.execute_cargo = false;
        }
        policy
    }

    /// Resolves configured `[[council.seats]]` (if present) or falls back to all discovered CLIs.
    #[must_use]
    pub fn resolve_seats(&self, discovery: &CliDiscovery) -> Vec<SeatSpec> {
        if self.council.seats.is_empty() {
            return default_seats(discovery);
        }
        self.council
            .seats
            .iter()
            .map(|entry| {
                let has_bin = match &entry.adapter {
                    CliAdapter::Custom(bin) => {
                        Path::new(bin).is_file() || discovery.has_in_path(bin)
                    }
                    other => discovery.binary_for(other).is_some(),
                };
                SeatSpec {
                    id: entry.id.clone(),
                    vendor: entry
                        .vendor
                        .clone()
                        .unwrap_or_else(|| entry.adapter.label().to_owned()),
                    adapter: entry.adapter.clone(),
                    model: entry.model.clone(),
                    timeout_secs: entry.timeout_secs.unwrap_or(self.council.fast_timeout_secs),
                    enabled: entry.enabled && has_bin,
                }
            })
            .collect()
    }

    /// Returns the timeout ceiling in seconds configured for a given [`DeliberationMode`].
    #[must_use]
    pub const fn timeout_for_mode(&self, mode: DeliberationMode) -> u64 {
        match mode {
            DeliberationMode::Parallel => self.council.fast_timeout_secs,
            DeliberationMode::Collaborate => self.council.collaborate_timeout_secs,
            DeliberationMode::Murderboard => self.council.murderboard_timeout_secs,
        }
    }

    /// Finds the configured [`SiteTarget`] matching an HTTP `Origin` header.
    #[must_use]
    pub fn find_site_by_origin(&self, origin: &str) -> Option<&SiteTarget> {
        let needle = origin.trim().trim_end_matches('/');
        self.sites.iter().find(|s| {
            s.origins
                .iter()
                .any(|o| o.trim().trim_end_matches('/').eq_ignore_ascii_case(needle))
        })
    }

    /// Converts `[webauthn]` settings into a [`crate::webauthn::WebAuthnPolicy`].
    #[cfg(feature = "webauthn")]
    #[must_use]
    pub fn to_webauthn_policy(&self) -> crate::webauthn::WebAuthnPolicy {
        crate::webauthn::WebAuthnPolicy {
            mode: self.webauthn.mode,
            user_verification: self.webauthn.user_verification,
            require_yubikey_aaguid: self.webauthn.require_yubikey_aaguid,
            allowed_aaguids: self.webauthn.allowed_aaguids.clone(),
            keys_path: self
                .webauthn
                .keys_path
                .clone()
                .unwrap_or_else(crate::webauthn::default_keys_path),
            session_ttl_secs: self.webauthn.session_ttl_secs.max(60),
        }
    }
}
