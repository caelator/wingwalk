#![forbid(unsafe_code)]

use crate::error::{Result, SandboxError};
use crate::fs_private::{ensure_private_dir, home_dir};
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use tokio::process::Command;

/// Injected, zero-global-state sandbox configuration passed explicitly into every confined
/// command builder and egress proxy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxContext {
    /// Local Wingwalk bridge TCP ports that sandboxed subprocesses must never reach via SSRF.
    pub blocked_bridge_ports: BTreeSet<u16>,
    /// Optional real user `$HOME` path (used to emit explicit credential/home deny rules).
    pub real_home: Option<PathBuf>,
    /// Per-job loopback egress proxy port (`127.0.0.1:<port>`), if enabled for AI CLI children.
    pub egress_proxy_port: Option<u16>,
    /// Whether verify/build commands are allowed outbound network access (default `false`).
    pub allow_verify_network: bool,
    /// Explicit Cargo target directory permitted for verify/build sandboxes (replaces reading
    /// unvalidated global `CARGO_TARGET_DIR` inside profile builders).
    pub cargo_target_dir: Option<PathBuf>,
}

impl Default for SandboxContext {
    fn default() -> Self {
        Self {
            blocked_bridge_ports: BTreeSet::new(),
            real_home: home_dir(),
            egress_proxy_port: None,
            allow_verify_network: false,
            cargo_target_dir: None,
        }
    }
}

impl SandboxContext {
    /// Creates a new fail-closed [`SandboxContext`] with the current user's detected `$HOME`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Blocks a local Wingwalk bridge TCP port from sandboxed subprocess SSRF.
    #[must_use]
    pub fn with_blocked_bridge_port(mut self, port: u16) -> Self {
        if port > 0 {
            self.blocked_bridge_ports.insert(port);
        }
        self
    }

    /// Overrides the real `$HOME` directory used when building deny rules (useful in tests).
    #[must_use]
    pub fn with_real_home(mut self, home: Option<PathBuf>) -> Self {
        self.real_home = home;
        self
    }

    /// Configures an active per-job loopback egress/credential proxy port.
    #[must_use]
    pub fn with_egress_proxy_port(mut self, port: u16) -> Self {
        if port > 0 {
            self.egress_proxy_port = Some(port);
        }
        self
    }

    /// Controls whether verify/build runners are permitted outbound network access (default `false`).
    #[must_use]
    pub const fn with_verify_network(mut self, allow: bool) -> Self {
        self.allow_verify_network = allow;
        self
    }

    /// Configures an explicit Cargo target directory allowed for verify/build confinement.
    #[must_use]
    pub fn with_cargo_target_dir(mut self, dir: Option<PathBuf>) -> Self {
        self.cargo_target_dir = dir;
        self
    }
}

/// OS-level filesystem confinement mode for AI CLI subprocesses.
#[derive(Clone, Debug)]
pub enum OsSandboxMode<'a> {
    ReadOnly {
        sandbox_dir: &'a Path,
        extra_read_dirs: &'a [PathBuf],
        adapter_config_dir: Option<&'a str>,
    },
    WorkspaceWrite {
        sandbox_dir: &'a Path,
        workspace_root: &'a Path,
        extra_read_dirs: &'a [PathBuf],
        adapter_config_dir: Option<&'a str>,
    },
}

/// Optional per-adapter OS sandbox refinements (never weakens `.env`, `.git`, SSH/cloud secrets,
/// deploy-CLI denials, or bridge SSRF isolation).
#[derive(Clone, Debug, Default)]
pub struct AdapterSandboxExtra<'a> {
    pub extra_read_files: &'a [PathBuf],
    pub extra_write_dirs: &'a [PathBuf],
    /// Opt-in read-only access to `~/Library/Keychains` on macOS (default `false` — discouraged
    /// when egress proxy auth is available).
    pub allow_keychain_read: bool,
    /// Force `HOME` to the ephemeral isolated sandbox home even when `adapter_config_dir` is set.
    pub force_isolated_home: bool,
    /// Disable ALL outbound network inside the sandbox (including direct internet and proxy).
    pub disable_network: bool,
    /// Explicit environment variables injected into the confined child (e.g., proxy URL + job token).
    pub env_overrides: &'a [(String, String)],
}

/// Validates that a path contains no NUL or newline control characters before embedding in sandbox rules.
pub fn validate_sandbox_path(p: &Path) -> Result<()> {
    let s = p.to_string_lossy();
    if s.contains('\0') || s.contains('\n') || s.contains('\r') {
        return Err(SandboxError::PolicyViolation(
            "invalid control character in sandbox path".into(),
        ));
    }
    Ok(())
}

/// Validates an `adapter_config_dir` relative subpath under `$HOME`.
///
/// Rejects empty strings, control characters, absolute paths, `.` and `..` components so an
/// adapter config path can never traverse outside `$HOME` or widen access to all of `$HOME`.
pub fn validate_adapter_config_dir(cfg_rel: &str) -> Result<PathBuf> {
    if cfg_rel.is_empty()
        || cfg_rel.contains('\0')
        || cfg_rel.contains('\n')
        || cfg_rel.contains('\r')
        || cfg_rel.starts_with('/')
        || cfg_rel.starts_with('\\')
    {
        return Err(SandboxError::PolicyViolation(format!(
            "invalid adapter_config_dir `{cfg_rel}`"
        )));
    }
    let mut clean = PathBuf::new();
    let mut normal_count = 0_usize;
    for comp in Path::new(cfg_rel).components() {
        match comp {
            Component::Normal(seg) => {
                if seg.is_empty() {
                    return Err(SandboxError::PolicyViolation(format!(
                        "empty component in adapter_config_dir `{cfg_rel}`"
                    )));
                }
                clean.push(seg);
                normal_count += 1;
            }
            Component::ParentDir
            | Component::CurDir
            | Component::RootDir
            | Component::Prefix(_) => {
                return Err(SandboxError::PolicyViolation(format!(
                    "disallowed path traversal component in adapter_config_dir `{cfg_rel}`"
                )));
            }
        }
    }
    if normal_count == 0 {
        return Err(SandboxError::PolicyViolation(format!(
            "adapter_config_dir `{cfg_rel}` resolved to empty path"
        )));
    }
    Ok(clean)
}

/// Builds a sanitized `PATH` containing standard system and user toolchain directories.
///
/// Rejects relative `PATH` entries (such as `.`) and entries containing control characters.
#[must_use]
pub fn build_safe_path_env(real_home: Option<&Path>) -> String {
    let mut path_parts: Vec<String> = vec![
        "/opt/homebrew/bin".to_owned(),
        "/usr/local/bin".to_owned(),
        "/usr/bin".to_owned(),
        "/bin".to_owned(),
    ];
    if let Some(home) = real_home
        && home.is_absolute()
    {
        path_parts.push(home.join(".local/bin").to_string_lossy().into_owned());
        path_parts.push(home.join(".cargo/bin").to_string_lossy().into_owned());
    }
    if let Ok(existing) = std::env::var("PATH") {
        for seg in existing.split(':') {
            if !seg.is_empty()
                && !seg.bytes().any(|b| b.is_ascii_control())
                && Path::new(seg).is_absolute()
                && !path_parts.iter().any(|p| p == seg)
            {
                path_parts.push(seg.to_owned());
            }
        }
    }
    path_parts.join(":")
}

pub(crate) struct ScrubbedCommandOptions<'a> {
    pub env_home: &'a Path,
    pub xdg_config_home: &'a Path,
    pub isolated_tmp: &'a Path,
    pub real_home: Option<&'a Path>,
    pub ensure_home_private: bool,
    pub strip_no_proxy: bool,
}

pub(crate) fn scrubbed_command_internal(
    bin: &Path,
    cwd: &Path,
    opts: &ScrubbedCommandOptions<'_>,
) -> Result<Command> {
    if opts.ensure_home_private {
        ensure_private_dir(opts.env_home)?;
    }
    ensure_private_dir(opts.xdg_config_home)?;
    ensure_private_dir(opts.isolated_tmp)?;

    let mut cmd = Command::new(bin);
    cmd.current_dir(cwd);
    cmd.env_clear();

    for key in [
        "USER",
        "LOGNAME",
        "LANG",
        "LC_ALL",
        "TERM",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "NO_PROXY",
        "no_proxy",
    ] {
        if opts.strip_no_proxy && (key == "NO_PROXY" || key == "no_proxy") {
            continue;
        }
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }

    cmd.env("HOME", opts.env_home);
    cmd.env("XDG_CONFIG_HOME", opts.xdg_config_home);
    cmd.env("TMPDIR", opts.isolated_tmp);
    cmd.env("PATH", build_safe_path_env(opts.real_home));
    Ok(cmd)
}

/// Constructs a `tokio::process::Command` with a scrubbed environment pointing `HOME`,
/// `XDG_CONFIG_HOME`, and `TMPDIR` at explicit isolated directories.
pub fn scrubbed_command_with_home(
    bin: &Path,
    cwd: &Path,
    isolated_home: &Path,
    isolated_tmp: &Path,
    real_home: Option<&Path>,
) -> Result<Command> {
    let xdg = isolated_home.join(".config");
    scrubbed_command_internal(
        bin,
        cwd,
        &ScrubbedCommandOptions {
            env_home: isolated_home,
            xdg_config_home: &xdg,
            isolated_tmp,
            real_home,
            ensure_home_private: true,
            strip_no_proxy: false,
        },
    )
}

/// Constructs a scrubbed `tokio::process::Command` for build/verify runners (`cargo`, `npm`, `pytest`)
/// using explicit isolated `HOME`/`TMPDIR` without leaking user secrets.
pub fn scrubbed_build_command(
    bin: &Path,
    cwd: &Path,
    isolated_home: &Path,
    isolated_tmp: &Path,
    real_home: Option<&Path>,
) -> Result<Command> {
    ensure_private_dir(isolated_home)?;
    ensure_private_dir(isolated_tmp)?;

    let mut cmd = Command::new(bin);
    cmd.current_dir(cwd);
    cmd.env_clear();

    for key in [
        "USER",
        "LOGNAME",
        "LANG",
        "LC_ALL",
        "TERM",
        "CARGO_HOME",
        "CARGO_TARGET_DIR",
        "RUSTUP_HOME",
        "RUSTUP_TOOLCHAIN",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "NO_PROXY",
        "no_proxy",
    ] {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }

    if let Some(home) = real_home {
        if std::env::var_os("CARGO_HOME").is_none() {
            cmd.env("CARGO_HOME", home.join(".cargo"));
        }
        if std::env::var_os("RUSTUP_HOME").is_none() {
            cmd.env("RUSTUP_HOME", home.join(".rustup"));
        }
    }
    cmd.env("HOME", isolated_home);
    cmd.env("TMPDIR", isolated_tmp);
    cmd.env("PATH", build_safe_path_env(real_home));
    Ok(cmd)
}
