#![forbid(unsafe_code)]

//! Pure declarative configuration DTOs for `wingwalk.toml`.
//!
//! Intentionally decoupled from `webauthn`, `council`, `repair`, and UI crates to prevent
//! cyclic crate dependencies.

use crate::error::{CoreError, Result};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use wingwalk_protocol::{
    AuthTier, DeliberationMode, RoutingMode, validate_chrome_extension_origin,
    validate_loopback_origin, validate_ssh_host, validate_ssh_user, validate_web_origin,
};

/// Current declarative configuration schema version (`wingwalk.toml`).
pub const CONFIG_SCHEMA_VERSION: u32 = 2;

/// Hard upper bound on trusted `wingwalk.toml` file size loaded from disk (1 MiB).
pub const MAX_TRUSTED_CONFIG_BYTES: usize = 1024 * 1024;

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

/// WebAuthn enforcement level on the localhost bridge (fail-closed default: `Strict`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebAuthnMode {
    Off,
    GatesOnly,
    #[default]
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
    #[serde(default)]
    pub auth_tier: AuthTier,
    pub user_verification: UserVerificationPolicy,
    pub require_yubikey_aaguid: bool,
    pub allowed_aaguids: Vec<String>,
    #[serde(default)]
    pub trust_anchors_pem_path: Option<String>,
    #[serde(default)]
    pub pinned_leaf_fingerprints_sha256: Vec<String>,
    pub keys_path: Option<PathBuf>,
    pub session_ttl_secs: u64,
}

impl Default for WebAuthnConfig {
    fn default() -> Self {
        Self {
            mode: WebAuthnMode::Strict,
            auth_tier: AuthTier::HardwareKeyStrict,
            user_verification: UserVerificationPolicy::Required,
            require_yubikey_aaguid: false,
            allowed_aaguids: Vec::new(),
            trust_anchors_pem_path: None,
            pinned_leaf_fingerprints_sha256: Vec::new(),
            keys_path: None,
            session_ttl_secs: 28_800,
        }
    }
}

/// `[bridge]` localhost web/webview server configuration.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BridgeConfig {
    pub port: u16,
    pub allow_origins: Vec<String>,
    pub extension_ids: Vec<String>,
    pub token: Option<String>,
    pub allow_mutations: bool,
}

impl fmt::Debug for BridgeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BridgeConfig")
            .field("port", &self.port)
            .field("allow_origins", &self.allow_origins)
            .field("extension_ids", &self.extension_ids)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("allow_mutations", &self.allow_mutations)
            .finish()
    }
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

fn is_blocked_metadata_hostname(bare_lower: &str) -> bool {
    matches!(
        bare_lower,
        "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "instance-data"
            | "metadata.aws.internal"
            | "metadata.azure.internal"
            | "internal.cloudapp.net"
    ) || bare_lower.ends_with(".metadata.google.internal")
        || bare_lower.ends_with(".metadata.goog")
        || bare_lower.ends_with(".instance-data")
        || bare_lower.ends_with(".metadata.aws.internal")
        || bare_lower.ends_with(".metadata.azure.internal")
        || bare_lower.ends_with(".internal.cloudapp.net")
}

fn parse_noncanonical_ipv4(host: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut vals: Vec<u32> = Vec::with_capacity(parts.len());
    for p in &parts {
        let val = if let Some(hex) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
            if hex.is_empty() {
                return None;
            }
            u32::from_str_radix(hex, 16).ok()?
        } else if p.len() > 1 && p.starts_with('0') && p.bytes().all(|b| (b'0'..=b'7').contains(&b))
        {
            u32::from_str_radix(p, 8).ok()?
        } else if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) {
            p.parse::<u32>().ok()?
        } else {
            return None;
        };
        vals.push(val);
    }
    let ip_u32 = match vals.as_slice() {
        [a] => *a,
        [a, b] if *a <= 0xff && *b <= 0xff_ffff => (a << 24) | b,
        [a, b, c] if *a <= 0xff && *b <= 0xff && *c <= 0xffff => (a << 24) | (b << 16) | c,
        [a, b, c, d] if *a <= 0xff && *b <= 0xff && *c <= 0xff && *d <= 0xff => {
            (a << 24) | (b << 16) | (c << 8) | d
        }
        _ => return None,
    };
    Some(Ipv4Addr::from(ip_u32))
}

fn is_blocked_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_metadata_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_blocked_metadata_v4(v4);
            }
            let segs = v6.segments();
            // Unspecified `::`, link-local `fe80::/10`, deprecated site-local `fec0::/10`,
            // AWS IPv6 IMDS `fd00:ec2::254`, IPv4-compatible `::a.b.c.d` (preserving `::1`),
            // IPv4-translated `::ffff:0:a.b.c.d`, NAT64 `64:ff9b::/96` & `64:ff9b:1::/48`,
            // 6to4 `2002::/16`, and Teredo `2001::/32`.
            v6.is_unspecified()
                || (segs[0] & 0xffc0) == 0xfe80
                || (segs[0] & 0xffc0) == 0xfec0
                || v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
                || (segs[0..6] == [0; 6] && !(segs[6] == 0 && segs[7] == 1))
                || segs[0..6] == [0, 0, 0, 0, 0xffff, 0]
                || (segs[0] == 0x0064
                    && segs[1] == 0xff9b
                    && (segs[2..6] == [0; 4] || segs[2] == 0x0001))
                || segs[0] == 0x2002
                || (segs[0] == 0x2001 && segs[1] == 0x0000)
        }
    }
}

fn is_blocked_metadata_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    // 0.0.0.0/8, 169.254.0.0/16 (link-local/IMDS), 100.100.100.200 (Alibaba IMDS)
    o[0] == 0
        || (o[0] == 169 && o[1] == 254)
        || (o[0] == 100 && o[1] == 100 && o[2] == 100 && o[3] == 200)
}

fn validate_streamed_frame_url(label: &str, raw: &str) -> Result<()> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed != raw {
        return Err(CoreError::Config(format!(
            "`{label}` must be a non-empty HTTP(S) URL without surrounding whitespace"
        )));
    }
    if !trimmed.is_ascii() || trimmed.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return Err(CoreError::Config(format!(
            "`{label}` contains invalid whitespace, control, or non-ASCII characters"
        )));
    }
    let rest = if let Some(r) = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
    {
        r
    } else {
        return Err(CoreError::Config(format!(
            "`{label}` must use http:// or https:// scheme"
        )));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return Err(CoreError::Config(format!(
            "`{label}` has invalid authority `{authority}`"
        )));
    }
    let (host, port_opt) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((v6_host, after_close)) = after_open.split_once(']') else {
            return Err(CoreError::Config(format!(
                "`{label}` has malformed IPv6 host"
            )));
        };
        let port = if after_close.is_empty() {
            None
        } else if let Some(p) = after_close.strip_prefix(':') {
            Some(p)
        } else {
            return Err(CoreError::Config(format!(
                "`{label}` has malformed IPv6 authority"
            )));
        };
        (v6_host, port)
    } else {
        match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    if host.is_empty() {
        return Err(CoreError::Config(format!("`{label}` must include a host")));
    }
    if let Some(p) = port_opt {
        let port = p
            .parse::<u16>()
            .map_err(|_| CoreError::Config(format!("`{label}` has invalid port `{p}`")))?;
        if port == 0 {
            return Err(CoreError::Config(format!("`{label}` cannot use port 0")));
        }
    }
    let bare = host.trim_end_matches('.').to_ascii_lowercase();
    if bare.is_empty() || bare.len() > 253 {
        return Err(CoreError::Config(format!(
            "`{label}` has invalid host `{host}`"
        )));
    }
    if is_blocked_metadata_hostname(&bare) {
        return Err(CoreError::Config(format!(
            "`{label}` targets blocked cloud metadata host `{bare}`"
        )));
    }
    if let Ok(ip) = bare.parse::<IpAddr>() {
        if is_blocked_metadata_ip(ip) {
            return Err(CoreError::Config(format!(
                "`{label}` targets blocked link-local/metadata IP `{ip}`"
            )));
        }
        return Ok(());
    }
    if parse_noncanonical_ipv4(&bare).is_some() {
        return Err(CoreError::Config(format!(
            "`{label}` disallows non-canonical numeric IPv4 literal `{bare}`"
        )));
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn current_euid() -> Option<u32> {
    use std::sync::OnceLock;
    static EUID: OnceLock<Option<u32>> = OnceLock::new();
    *EUID.get_or_init(|| {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;
            if let Ok(meta) = fs::metadata("/proc/self") {
                return Some(meta.uid());
            }
        }
        let out = std::process::Command::new("/usr/bin/id")
            .arg("-u")
            .env_clear()
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        std::str::from_utf8(&out.stdout)
            .ok()?
            .trim()
            .parse::<u32>()
            .ok()
    })
}

#[cfg(unix)]
pub(crate) fn open_file_nofollow(path: &Path) -> std::io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;

    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    const O_NOFOLLOW: i32 = 0x0100;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    const O_NOFOLLOW: i32 = 0o100_000;
    #[cfg(all(
        target_os = "linux",
        not(any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        ))
    ))]
    const O_NOFOLLOW: i32 = 0o400_000;
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    const O_NOFOLLOW: i32 = 0;

    fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
}

#[cfg(not(unix))]
pub(crate) fn open_file_nofollow(path: &Path) -> std::io::Result<fs::File> {
    fs::OpenOptions::new().read(true).open(path)
}

pub(crate) fn read_bounded(file: fs::File, max_bytes: usize, label: &Path) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    file.take(max_bytes as u64 + 1).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(CoreError::Config(format!(
            "config file exceeds {max_bytes} byte limit: {}",
            label.display()
        )));
    }
    Ok(buf)
}

impl WingwalkConfig {
    /// Parses and validates a TOML configuration string.
    pub fn from_toml_str(input: &str) -> Result<Self> {
        let cfg: Self = toml::from_str(input)?;
        if cfg.schema_version == 0 || cfg.schema_version > CONFIG_SCHEMA_VERSION {
            return Err(CoreError::Config(format!(
                "unsupported schema_version {}: expected 1..={CONFIG_SCHEMA_VERSION}",
                cfg.schema_version
            )));
        }
        validate_command_argv("repair.verify_cmd", cfg.repair.verify_cmd.as_ref())?;
        validate_command_argv("repair.build_cmd", cfg.repair.build_cmd.as_ref())?;
        validate_command_argv("repair.deploy_cmd", cfg.repair.deploy_cmd.as_ref())?;
        validate_command_argv("repair.relaunch_cmd", cfg.repair.relaunch_cmd.as_ref())?;
        validate_command_argv("voice.stt_cmd", cfg.voice.stt_cmd.as_ref())?;
        let mut ids = std::collections::BTreeSet::new();
        for seat in &cfg.council.seats {
            if seat.id.trim().is_empty()
                || !ids.insert(&seat.id)
                || seat.timeout_secs.is_some_and(|s| !(1..=3600).contains(&s))
                || seat.model.as_ref().is_some_and(|m| {
                    m.is_empty() || m.starts_with('-') || m.chars().any(char::is_whitespace)
                })
            {
                return Err(CoreError::Config(
                    "invalid or duplicate council seat, timeout or model".into(),
                ));
            }
        }
        if cfg.council.default_seat_count == Some(0)
            || [
                cfg.council.fast_timeout_secs,
                cfg.council.collaborate_timeout_secs,
                cfg.council.murderboard_timeout_secs,
                cfg.council.heartbeat_secs,
                cfg.council.checkin_warn_secs,
            ]
            .iter()
            .any(|s| !(1..=86400).contains(s))
        {
            return Err(CoreError::Config("invalid council count or timeout".into()));
        }
        for origin in &cfg.bridge.allow_origins {
            // Bridge CORS stays strictly local: loopback origins or exact extension origins only.
            if validate_loopback_origin(origin).is_err() {
                validate_chrome_extension_origin(origin).map_err(|_| {
                    CoreError::Config(format!(
                        "`bridge.allow_origins` entry `{origin}` must be a loopback origin or \
                         chrome-extension://<32-char-id>"
                    ))
                })?;
            }
        }
        for st in &cfg.streamed_targets {
            validate_streamed_frame_url("streamed_targets.frame_url", &st.frame_url)?;
        }
        for site in &cfg.sites {
            validate_command_argv("sites.verify_cmd", site.verify_cmd.as_ref())?;
            validate_command_argv("sites.build_cmd", site.build_cmd.as_ref())?;
            validate_command_argv("sites.deploy_cmd", site.deploy_cmd.as_ref())?;
            validate_command_argv("sites.relaunch_cmd", site.relaunch_cmd.as_ref())?;
            for origin in &site.origins {
                validate_web_origin(origin)?;
            }
            if let Some(ref st) = site.streamed {
                validate_streamed_frame_url("sites.streamed.frame_url", &st.frame_url)?;
            }
            if let Some(ref ssh) = site.ssh {
                validate_ssh_host(&ssh.host)?;
                if let Some(ref user) = ssh.user {
                    validate_ssh_user(user)?;
                }
            }
        }
        Ok(cfg)
    }

    /// Loads a trusted `wingwalk.toml` file from disk via `O_NOFOLLOW` + `fstat`, refusing
    /// symlinks, non-regular files, oversized configs (>1 MiB), foreign owners, and
    /// group/world-writable files.
    pub fn load_trusted(path: &Path) -> Result<Self> {
        let pre_meta = fs::symlink_metadata(path)?;
        if pre_meta.file_type().is_symlink() {
            return Err(CoreError::Config(format!(
                "refusing to load symlinked config: {}",
                path.display()
            )));
        }
        if !pre_meta.is_file() {
            return Err(CoreError::Config(format!(
                "refusing non-regular config file: {}",
                path.display()
            )));
        }
        let file = open_file_nofollow(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(CoreError::Config(format!(
                "refusing non-regular config file: {}",
                path.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            if (meta.permissions().mode() & 0o022) != 0 {
                return Err(CoreError::Config(format!(
                    "refusing to load group/world-writable config file: {}",
                    path.display()
                )));
            }
            let Some(euid) = current_euid() else {
                return Err(CoreError::Config(
                    "unable to determine effective user ID for config ownership check".into(),
                ));
            };
            let owner = meta.uid();
            if owner != euid && owner != 0 {
                return Err(CoreError::Config(format!(
                    "refusing config owned by uid {owner} (expected {euid} or root): {}",
                    path.display()
                )));
            }
        }
        let bytes = read_bounded(file, MAX_TRUSTED_CONFIG_BYTES, path)?;
        let body = String::from_utf8(bytes)
            .map_err(|e| CoreError::Config(format!("config is not valid UTF-8: {e}")))?;
        let (body, _) = crate::migrate::migrate_v1_wingwalk_toml(&body)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::random_hex;

    #[test]
    fn webauthn_defaults_fail_closed_and_bridge_debug_redacts_token() {
        let cfg = WingwalkConfig::default();
        assert_eq!(cfg.webauthn.mode, WebAuthnMode::Strict);
        assert_eq!(cfg.webauthn.auth_tier, AuthTier::HardwareKeyStrict);
        assert!(cfg.webauthn.trust_anchors_pem_path.is_none());
        assert!(cfg.webauthn.pinned_leaf_fingerprints_sha256.is_empty());
        assert!(!cfg.repair.auto_test_in_worktree);

        let b = BridgeConfig {
            token: Some("super-secret-bearer-token".into()),
            ..Default::default()
        };
        let dbg = format!("{b:?}");
        assert!(!dbg.contains("super-secret-bearer-token"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn from_toml_str_validates_schema_version_origins_frame_url_and_stt_cmd() {
        assert!(WingwalkConfig::from_toml_str("schema_version = 99\n").is_err());
        assert!(WingwalkConfig::from_toml_str("schema_version = 0\n").is_err());
        assert!(WingwalkConfig::from_toml_str("[voice]\nstt_cmd = []\n").is_err());
        assert!(
            WingwalkConfig::from_toml_str("[bridge]\nallow_origins = [\"https://evil.test\"]\n")
                .is_err()
        );
        // Remote site origins are legitimate targets; bridge CORS stays loopback/extension-only.
        assert!(
            WingwalkConfig::from_toml_str(
                "[[sites]]\nname = \"s\"\norigins = [\"https://staging.example.com\"]\n"
            )
            .is_ok()
        );
        for bad_site_origin in [
            "https://user@example.com",
            "https://example.com/path",
            "https://example.com:0",
        ] {
            assert!(
                WingwalkConfig::from_toml_str(&format!(
                    "[[sites]]\nname = \"s\"\norigins = [\"{bad_site_origin}\"]\n"
                ))
                .is_err(),
                "expected rejection for site origin `{bad_site_origin}`"
            );
        }
        assert!(
            WingwalkConfig::from_toml_str(
                "[bridge]\nallow_origins = [\"chrome-extension://abcdefghijklmnopabcdefghijklmnop\"]\n"
            )
            .is_ok()
        );
        assert!(
            WingwalkConfig::from_toml_str(
                "[bridge]\nallow_origins = [\"https://staging.example.com\"]\n"
            )
            .is_err()
        );
        assert!(
            WingwalkConfig::from_toml_str(
                "[[streamed_targets]]\nframe_url = \"http://169.254.169.254/latest/meta-data\"\n"
            )
            .is_err()
        );
        assert!(WingwalkConfig::from_toml_str("[[streamed_targets]]\nframe_url = \"\"\n").is_err());

        for bad_frame_url in [
            "http://metadata/x",
            "http://metadata.google.internal/x",
            "http://sub.METADATA.GOOGLE.INTERNAL./x",
            "http://metadata.goog/x",
            "http://instance-data/x",
            "http://metadata.aws.internal/x",
            "http://metadata.azure.internal/x",
            "http://vm.internal.cloudapp.net/x",
            "http://2852039166/x",
            "http://0xa9fea9fe/x",
            "http://0251.0376.0251.0376/x",
            "http://169.254.43518/x",
            "http://0x7f.1/x",
            "http://169.254.169.254./x",
            "http://0.0.0.1/x",
            "http://100.100.100.200/x",
            "http://[::]/x",
            "http://[fe80::1]/x",
            "http://[fec0::1]/x",
            "http://[feff::1]/x",
            "http://[fd00:ec2::254]/x",
            "http://[64:ff9b::169.254.169.254]/x",
            "http://[64:ff9b::192.0.2.1]/x",
            "http://[64:ff9b:1::1]/x",
            "http://[::169.254.169.254]/x",
            "http://[::192.0.2.1]/x",
            "http://[::ffff:169.254.169.254]/x",
            "http://[::ffff:0:169.254.169.254]/x",
            "http://[::ffff:0:192.0.2.1]/x",
            "http://[2002:a9fe:a9fe::]/x",
            "http://[2002:c000:0201::]/x",
            "http://[2001::a9fe:a9fe]/x",
            "http://[2001::1]/x",
            "http://./x",
        ] {
            assert!(
                WingwalkConfig::from_toml_str(&format!(
                    "[[streamed_targets]]\nframe_url = \"{bad_frame_url}\"\n"
                ))
                .is_err(),
                "expected rejection for streamed frame_url `{bad_frame_url}`"
            );
        }
        for good_frame_url in [
            "http://127.0.0.1:18765/frame",
            "http://[::1]:18765/frame",
            "http://192.0.2.10:8080/frame",
            "https://[2001:db8::1]:8443/stream",
            "http://[::ffff:192.0.2.10]:8080/frame",
            "https://tv.example.com/frame",
        ] {
            assert!(
                WingwalkConfig::from_toml_str(&format!(
                    "[[streamed_targets]]\nframe_url = \"{good_frame_url}\"\n"
                ))
                .is_ok(),
                "expected valid streamed frame_url `{good_frame_url}` to be accepted"
            );
        }

        let valid = WingwalkConfig::from_toml_str(
            r#"
schema_version = 2
[bridge]
allow_origins = ["http://localhost:3000"]
[voice]
stt_cmd = ["whisper", "--model", "base"]
[webauthn]
auth_tier = "platform_passkey"
trust_anchors_pem_path = "/etc/wingwalk/roots.pem"
pinned_leaf_fingerprints_sha256 = ["deadbeef"]
[[sites]]
name = "tv"
kind = "streamed"
origins = ["http://127.0.0.1:8080"]
[sites.streamed]
frame_url = "http://127.0.0.1:18765/frame"
"#,
        )
        .unwrap();
        assert_eq!(valid.webauthn.mode, WebAuthnMode::Strict);
        assert_eq!(valid.webauthn.auth_tier, AuthTier::PlatformPasskey);
        assert_eq!(
            valid.webauthn.trust_anchors_pem_path.as_deref(),
            Some("/etc/wingwalk/roots.pem")
        );
        assert_eq!(
            valid.webauthn.pinned_leaf_fingerprints_sha256,
            vec!["deadbeef"]
        );
    }

    #[cfg(unix)]
    #[test]
    fn load_trusted_rejects_symlinks_world_writable_and_oversized_files() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = std::env::temp_dir().join(format!("wingwalk-cfg-test-{}", random_hex(6)));
        fs::create_dir_all(&dir).unwrap();

        let real = dir.join("wingwalk.toml");
        fs::write(&real, "schema_version = 2\n").unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(WingwalkConfig::load_trusted(&real).is_ok());

        let link = dir.join("link.toml");
        symlink(&real, &link).unwrap();
        assert!(WingwalkConfig::load_trusted(&link).is_err());

        fs::set_permissions(&real, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(WingwalkConfig::load_trusted(&real).is_err());

        let big = dir.join("big.toml");
        fs::write(&big, vec![b'#'; MAX_TRUSTED_CONFIG_BYTES + 16]).unwrap();
        fs::set_permissions(&big, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(WingwalkConfig::load_trusted(&big).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
