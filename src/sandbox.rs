use crate::crypto::random_hex;
use crate::{Error, Result};
use serde_json::Value;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

const MAX_CAPTURE_BYTES: usize = 4 * 1024 * 1024;
static ISOLATED_HOME_ROOT: OnceLock<PathBuf> = OnceLock::new();
static BLOCKED_BRIDGE_PORTS: OnceLock<Mutex<BTreeSet<u16>>> = OnceLock::new();
static LAST_BLOCKED_BRIDGE_PORT: AtomicU16 = AtomicU16::new(0);

fn blocked_ports_set() -> &'static Mutex<BTreeSet<u16>> {
    BLOCKED_BRIDGE_PORTS.get_or_init(|| Mutex::new(BTreeSet::new()))
}

/// Registers a local bridge TCP port so sandboxed subprocesses cannot reach it via SSRF.
/// Passing `0` removes the last port registered via [`set_blocked_bridge_port`].
pub fn set_blocked_bridge_port(port: u16) {
    if port > 0 {
        blocked_ports_set()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(port);
        LAST_BLOCKED_BRIDGE_PORT.store(port, Ordering::Relaxed);
    } else {
        let prev = LAST_BLOCKED_BRIDGE_PORT.swap(0, Ordering::Relaxed);
        if prev > 0 {
            blocked_ports_set()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&prev);
        }
    }
}

/// Unregisters a specific local bridge TCP port from the Seatbelt SSRF blocklist.
pub fn clear_blocked_bridge_port(port: u16) {
    if port > 0 {
        blocked_ports_set()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&port);
    }
}

#[must_use]
fn active_blocked_bridge_ports() -> Vec<u16> {
    blocked_ports_set()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .copied()
        .collect()
}

#[cfg(unix)]
fn create_dir_0700(path: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(path)?;
    Ok(())
}

#[cfg(not(unix))]
fn create_dir_0700(path: &Path) -> Result<()> {
    fs::create_dir(path)?;
    Ok(())
}

#[cfg(unix)]
fn ensure_private_dir(path: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(Error::PolicyViolation(format!(
                "refusing non-directory or symlinked private directory: {}",
                path.display()
            )));
        }
        let perms = fs::Permissions::from_mode(0o700);
        fs::set_permissions(path, perms)?;
        return Ok(());
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        fs::create_dir_all(parent)?;
    }
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(path)?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(Error::PolicyViolation(format!(
                    "refusing symlinked private directory: {}",
                    path.display()
                )));
            }
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
            Ok(())
        }
        Err(e) => Err(Error::Io(e)),
    }
}

#[cfg(not(unix))]
fn ensure_private_dir(path: &Path) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(Error::PolicyViolation(format!(
                "refusing non-directory or symlinked private directory: {}",
                path.display()
            )));
        }
        return Ok(());
    }
    fs::create_dir_all(path)?;
    Ok(())
}

/// Creates a fresh `0o700` directory under `base` with a CSPRNG suffix using atomic creation.
pub fn create_private_dir_unique(base: &Path, prefix: &str) -> Result<PathBuf> {
    if !base.exists() {
        fs::create_dir_all(base)?;
    }
    for _ in 0..8 {
        let dir = base.join(format!("wingwalk-{prefix}-{}", random_hex(16)));
        match create_dir_0700(&dir) {
            Ok(()) => {
                let meta = fs::symlink_metadata(&dir)?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(Error::PolicyViolation(format!(
                        "created sandbox directory is not a regular directory: {}",
                        dir.display()
                    )));
                }
                return Ok(dir);
            }
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(Error::PolicyViolation(
        "failed to allocate unique private directory".into(),
    ))
}

/// Returns a user-private `0o700` capture directory (never shared `/tmp/wingwalk-captures`).
pub fn private_capture_dir() -> Result<PathBuf> {
    let base = if let Some(xdg_runtime) = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
    {
        xdg_runtime.join("wingwalk")
    } else if let Some(home) = home_dir() {
        #[cfg(target_os = "macos")]
        {
            home.join("Library/Caches/wingwalk")
        }
        #[cfg(not(target_os = "macos"))]
        {
            std::env::var_os("XDG_CACHE_HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(".cache"))
                .join("wingwalk")
        }
    } else {
        static FALLBACK_CAPTURE_ROOT: OnceLock<PathBuf> = OnceLock::new();
        if let Some(existing) = FALLBACK_CAPTURE_ROOT.get() {
            existing.clone()
        } else {
            let dir = create_private_dir_unique(&std::env::temp_dir(), "captures")?;
            let _ = FALLBACK_CAPTURE_ROOT.set(dir.clone());
            FALLBACK_CAPTURE_ROOT.get().cloned().unwrap_or(dir)
        }
    };

    ensure_private_dir(&base)?;
    let captures = base.join("captures");
    ensure_private_dir(&captures)?;
    Ok(captures)
}

/// Generates a unique `0o700`-parented capture file path with a CSPRNG suffix.
pub fn unique_private_capture_path(prefix: &str, ext: &str) -> Result<PathBuf> {
    let dir = private_capture_dir()?;
    let clean_ext = ext.trim_start_matches('.');
    Ok(dir.join(format!("{prefix}-{}.{clean_ext}", random_hex(12))))
}

/// Writes `bytes` exclusively (`create_new(true)`) with `0o600` permissions on Unix.
pub fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_private_dir(parent)?;
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

/// Applies `0o600` permissions via an open handle on an existing regular file on Unix.
pub fn set_private_file_permissions(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(Error::PolicyViolation(format!(
                "refusing non-regular or symlinked private file: {}",
                path.display()
            )));
        }
        let file = OpenOptions::new().read(true).open(path)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn isolated_default_home() -> PathBuf {
    if let Some(existing) = ISOLATED_HOME_ROOT.get() {
        let _ = ensure_private_dir(existing);
        let _ = ensure_private_dir(&existing.join("home"));
        let _ = ensure_private_dir(&existing.join("home/.config"));
        let _ = ensure_private_dir(&existing.join("tmp"));
        return existing.clone();
    }
    let created = create_private_dir_unique(&std::env::temp_dir(), "iso-home")
        .unwrap_or_else(|_| std::env::temp_dir());
    let _ = ensure_private_dir(&created.join("home"));
    let _ = ensure_private_dir(&created.join("home/.config"));
    let _ = ensure_private_dir(&created.join("tmp"));
    let _ = ISOLATED_HOME_ROOT.set(created.clone());
    ISOLATED_HOME_ROOT.get().cloned().unwrap_or(created)
}

/// Disposable `0o700` temp directory isolated per AI CLI seat invocation, deleted on `Drop`.
#[derive(Debug)]
pub struct EphemeralSandbox {
    path: PathBuf,
}

impl EphemeralSandbox {
    /// Creates a fresh empty `0o700` directory inside `std::env::temp_dir()` with isolated
    /// `home/`, `tmp/`, and `images/` subdirectories.
    pub fn new(prefix: &str) -> Result<Self> {
        let dir = create_private_dir_unique(&std::env::temp_dir(), prefix)?;
        let sb = Self { path: dir };
        ensure_private_dir(&sb.home_path())?;
        ensure_private_dir(&sb.home_path().join(".config"))?;
        ensure_private_dir(&sb.tmp_path())?;
        ensure_private_dir(&sb.images_path())?;
        Ok(sb)
    }

    /// Path to the ephemeral sandbox root directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Isolated `HOME` directory inside the sandbox.
    #[must_use]
    pub fn home_path(&self) -> PathBuf {
        self.path.join("home")
    }

    /// Isolated `TMPDIR` directory inside the sandbox.
    #[must_use]
    pub fn tmp_path(&self) -> PathBuf {
        self.path.join("tmp")
    }

    /// Isolated image staging directory inside the sandbox.
    #[must_use]
    pub fn images_path(&self) -> PathBuf {
        self.path.join("images")
    }

    /// Copies validated regular image files into `images/` with `0o600` permissions.
    pub fn stage_images(&self, image_paths: &[PathBuf]) -> Result<Vec<PathBuf>> {
        let images_dir = self.images_path();
        ensure_private_dir(&images_dir)?;
        let mut staged = Vec::new();
        for (idx, src) in image_paths.iter().enumerate() {
            let Ok(meta) = fs::symlink_metadata(src) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(Error::PolicyViolation(format!(
                    "refusing non-regular or symlinked visual attachment: {}",
                    src.display()
                )));
            }
            let ext = src
                .extension()
                .and_then(|e| e.to_str())
                .map(str::to_ascii_lowercase)
                .unwrap_or_default();
            if !matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "webp") {
                return Err(Error::PolicyViolation(format!(
                    "refusing non-image attachment `{}`",
                    src.display()
                )));
            }
            let canonical = fs::canonicalize(src)?;
            let bytes = fs::read(&canonical)?;
            let dst = images_dir.join(format!("img-{idx}-{}.{ext}", random_hex(8)));
            write_private_file(&dst, &bytes)?;
            staged.push(dst);
        }
        Ok(staged)
    }
}

impl Drop for EphemeralSandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn build_safe_path_env() -> String {
    let mut path_parts: Vec<String> =
        vec!["/opt/homebrew/bin".to_owned(), "/usr/local/bin".to_owned()];
    if let Some(home) = home_dir() {
        path_parts.push(home.join(".local/bin").to_string_lossy().into_owned());
        path_parts.push(home.join(".cargo/bin").to_string_lossy().into_owned());
    }
    if let Ok(existing) = std::env::var("PATH") {
        for seg in existing.split(':') {
            if !seg.is_empty() && !path_parts.iter().any(|p| p == seg) {
                path_parts.push(seg.to_owned());
            }
        }
    }
    path_parts.join(":")
}

/// Constructs a `tokio::process::Command` with a scrubbed environment that **never** forwards
/// the user's real `HOME` directory or arbitrary secrets.
#[must_use]
pub fn scrubbed_command(bin: &Path, cwd: &Path) -> Command {
    let iso_root = isolated_default_home();
    let iso_home = iso_root.join("home");
    let iso_tmp = iso_root.join("tmp");
    scrubbed_command_with_home(bin, cwd, &iso_home, &iso_tmp)
}

/// Constructs a scrubbed `tokio::process::Command` pointing `HOME`, `XDG_CONFIG_HOME`, and `TMPDIR`
/// at explicit isolated directories.
#[must_use]
pub fn scrubbed_command_with_home(
    bin: &Path,
    cwd: &Path,
    isolated_home: &Path,
    isolated_tmp: &Path,
) -> Command {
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
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }

    cmd.env("HOME", isolated_home);
    cmd.env("XDG_CONFIG_HOME", isolated_home.join(".config"));
    cmd.env("TMPDIR", isolated_tmp);
    cmd.env("PATH", build_safe_path_env());
    cmd
}

/// Constructs a scrubbed `tokio::process::Command` for trusted workspace build/verify/deploy
/// runners (`cargo`, `npm`, `go`, `pytest`) that need toolchain locations without leaking secrets.
#[must_use]
pub fn scrubbed_build_command(bin: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(bin);
    cmd.current_dir(cwd);
    cmd.env_clear();

    for key in [
        "USER",
        "LOGNAME",
        "LANG",
        "LC_ALL",
        "TMPDIR",
        "TERM",
        "CARGO_HOME",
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

    if let Some(home) = home_dir() {
        if std::env::var_os("CARGO_HOME").is_none() {
            cmd.env("CARGO_HOME", home.join(".cargo"));
        }
        if std::env::var_os("RUSTUP_HOME").is_none() {
            cmd.env("RUSTUP_HOME", home.join(".rustup"));
        }
    }
    let iso_root = isolated_default_home();
    cmd.env("HOME", iso_root.join("home"));
    cmd.env("PATH", build_safe_path_env());
    cmd
}

/// OS-level confinement mode for AI CLI subprocesses.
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

fn validate_sbpl_path_component(p: &Path) -> Result<()> {
    let s = p.to_string_lossy();
    if s.contains('\0') || s.contains('\n') || s.contains('\r') {
        return Err(Error::PolicyViolation(
            "invalid control character in sandbox path".into(),
        ));
    }
    Ok(())
}

fn escape_sbpl_str(p: &Path) -> String {
    let s = p.to_string_lossy();
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\0' | '\n' | '\r' => {}
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    out
}

fn escape_sbpl_raw(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\0' | '\n' | '\r' => {}
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    out
}

const DEPLOY_CLI_DENY_PRIMARY: &str = "(deny process-exec (regex #\"/(fly|flyctl|gh)$\"))";
const DEPLOY_CLI_DENY_SECONDARY: &str = "(deny process-exec (regex #\"/(wrangler|vercel|netlify|kubectl|helm|terraform|aws|gcloud|az|ssh|scp|sftp|rsync)$\"))";

const SECRET_SUBPATHS: &[&str] = &[
    ".ssh",
    ".aws",
    ".kube",
    ".gnupg",
    ".config/gcloud",
    ".config/gh",
    ".config/hub",
    ".config/fly",
    ".config/wingwalk",
    ".fly",
    ".wrangler",
    ".docker",
    "Library/Keychains",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".git-credentials",
];

fn resolve_sbpl_path(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let mut suffix: Vec<OsString> = Vec::new();
    let mut cur = Some(path);
    while let Some(p) = cur {
        if let Ok(canon) = fs::canonicalize(p) {
            let mut out = canon;
            for seg in suffix.iter().rev() {
                out.push(seg);
            }
            return out;
        }
        if let Some(name) = p.file_name() {
            suffix.push(name.to_os_string());
        }
        cur = p.parent().filter(|parent| !parent.as_os_str().is_empty());
    }
    path.to_path_buf()
}

/// Builds a macOS Seatbelt (`sandbox-exec -p`) profile enforcing filesystem confinement and
/// blocking sensitive credential directories (`~/.ssh`, `~/.aws`, `~/.kube`, Keychains, `.env*`).
#[must_use]
pub fn build_seatbelt_profile(mode: &OsSandboxMode<'_>, real_home: Option<&Path>) -> String {
    let ports = active_blocked_bridge_ports();
    build_seatbelt_profile_with_ports(mode, real_home, &ports)
}

/// Builds a macOS Seatbelt (`sandbox-exec -p`) profile with explicit local bridge port denial.
#[must_use]
pub fn build_seatbelt_profile_with_port(
    mode: &OsSandboxMode<'_>,
    real_home: Option<&Path>,
    blocked_bridge_port: Option<u16>,
) -> String {
    let ports: Vec<u16> = blocked_bridge_port.into_iter().filter(|&p| p > 0).collect();
    build_seatbelt_profile_with_ports(mode, real_home, &ports)
}

fn build_seatbelt_profile_with_ports(
    mode: &OsSandboxMode<'_>,
    real_home: Option<&Path>,
    blocked_bridge_ports: &[u16],
) -> String {
    let resolved_home = real_home.map(resolve_sbpl_path);
    let mut rules = vec![
        "(version 1)".to_owned(),
        "(allow default)".to_owned(),
        // Block .env / .env.* reads everywhere.
        "(deny file-read* (regex #\"(^|/)\\.env($|\\.)\"))".to_owned(),
        // Prevent prompt-injected AI subprocesses from directly invoking deployment/GitHub CLIs.
        DEPLOY_CLI_DENY_PRIMARY.to_owned(),
        DEPLOY_CLI_DENY_SECONDARY.to_owned(),
    ];

    for &port in blocked_bridge_ports {
        if port > 0 {
            rules.push(format!(
                "(deny network-outbound (remote tcp \"localhost:{port}\"))"
            ));
        }
    }

    match mode {
        OsSandboxMode::ReadOnly {
            sandbox_dir,
            extra_read_dirs,
            adapter_config_dir,
        } => {
            let resolved_sb = resolve_sbpl_path(sandbox_dir);
            if let Some(ref home) = resolved_home {
                let home_esc = escape_sbpl_str(home);
                rules.push(format!("(deny file-read* (subpath \"{home_esc}\"))"));
                if let Some(cfg_rel) = adapter_config_dir {
                    let clean_rel = cfg_rel.trim_start_matches('/');
                    let cfg_path = resolve_sbpl_path(&home.join(clean_rel));
                    rules.push(format!(
                        "(allow file-read* (subpath \"{}\"))",
                        escape_sbpl_str(&cfg_path)
                    ));
                }
                for exec_rel in [".local", ".cargo/bin"] {
                    let p = resolve_sbpl_path(&home.join(exec_rel));
                    rules.push(format!(
                        "(allow file-read* (subpath \"{}\"))",
                        escape_sbpl_str(&p)
                    ));
                }
            }
            rules.push(format!(
                "(allow file-read* (subpath \"{}\"))",
                escape_sbpl_str(&resolved_sb)
            ));
            for d in *extra_read_dirs {
                let resolved_d = resolve_sbpl_path(d);
                rules.push(format!(
                    "(allow file-read* (subpath \"{}\"))",
                    escape_sbpl_str(&resolved_d)
                ));
            }
            // Write confinement: deny all writes except inside sandbox_dir and /dev/null.
            rules.push("(deny file-write*)".to_owned());
            rules.push(format!(
                "(allow file-write* (subpath \"{}\") (literal \"/dev/null\"))",
                escape_sbpl_str(&resolved_sb)
            ));
        }
        OsSandboxMode::WorkspaceWrite {
            sandbox_dir,
            workspace_root,
            extra_read_dirs,
            adapter_config_dir,
        } => {
            let resolved_sb = resolve_sbpl_path(sandbox_dir);
            let resolved_ws = resolve_sbpl_path(workspace_root);
            if let Some(ref home) = resolved_home {
                let home_esc = escape_sbpl_str(home);
                rules.push(format!("(deny file-read* (subpath \"{home_esc}\"))"));
                if let Some(cfg_rel) = adapter_config_dir {
                    let clean_rel = cfg_rel.trim_start_matches('/');
                    let cfg_path = resolve_sbpl_path(&home.join(clean_rel));
                    rules.push(format!(
                        "(allow file-read* (subpath \"{}\"))",
                        escape_sbpl_str(&cfg_path)
                    ));
                }
                for exec_rel in [".local", ".cargo/bin"] {
                    let p = resolve_sbpl_path(&home.join(exec_rel));
                    rules.push(format!(
                        "(allow file-read* (subpath \"{}\"))",
                        escape_sbpl_str(&p)
                    ));
                }
            }
            rules.push(format!(
                "(allow file-read* (subpath \"{}\") (subpath \"{}\"))",
                escape_sbpl_str(&resolved_sb),
                escape_sbpl_str(&resolved_ws)
            ));
            for d in *extra_read_dirs {
                let resolved_d = resolve_sbpl_path(d);
                rules.push(format!(
                    "(allow file-read* (subpath \"{}\"))",
                    escape_sbpl_str(&resolved_d)
                ));
            }
            // Write confinement: only workspace_root, sandbox_dir, and /dev/null.
            rules.push("(deny file-write*)".to_owned());
            rules.push(format!(
                "(allow file-write* (subpath \"{}\") (subpath \"{}\") (literal \"/dev/null\"))",
                escape_sbpl_str(&resolved_ws),
                escape_sbpl_str(&resolved_sb)
            ));
            // Block modifying sensitive build/config/deploy/git files inside workspace_root.
            for blocked in [
                ".git/config",
                ".git/hooks",
                ".github",
                "wingwalk.toml",
                ".cargo",
                "Cargo.toml",
                "Cargo.lock",
                "package.json",
                "build.rs",
                "Dockerfile",
                "Dockerfile.rust",
                "fly.toml",
                "fly.rust.toml",
                "scripts/release",
            ] {
                let bp = resolved_ws.join(blocked);
                rules.push(format!(
                    "(deny file-write* (subpath \"{}\") (literal \"{}\"))",
                    escape_sbpl_str(&bp),
                    escape_sbpl_str(&bp)
                ));
            }
            rules.push("(deny file-write* (regex #\"/build\\.rs$\"))".to_owned());
            // Monorepo nested protection across any depth.
            rules.push(
                "(deny file-write* (regex #\"(^|/)(\\.git|\\.cargo|\\.github|\\.husky)(/|$)\"))"
                    .to_owned(),
            );
            rules.push(
                "(deny file-write* (regex #\"(^|/)(Cargo\\.toml|Cargo\\.lock|package\\.json|package-lock\\.json|pnpm-lock\\.yaml|yarn\\.lock|pyproject\\.toml|setup\\.py|wingwalk\\.toml|rust-toolchain(\\.toml)?|Makefile|Justfile|Dockerfile(\\..*)?|fly(\\..*)?\\.toml|docker-compose.*\\.ya?ml|\\.env(\\..*)?)$\"))"
                    .to_owned(),
            );
        }
    }

    // Re-apply explicit credential denies last so they override any broader subpath allow.
    if let Some(ref home) = resolved_home {
        for rel in SECRET_SUBPATHS {
            let p = resolve_sbpl_path(&home.join(rel));
            let esc = escape_sbpl_str(&p);
            rules.push(format!(
                "(deny file-read* (subpath \"{esc}\") (literal \"{esc}\"))"
            ));
        }
    }
    let _ = escape_sbpl_raw("");

    rules.join("\n")
}

/// Builds a macOS Seatbelt (`sandbox-exec -p`) profile for `verify_cmd` / `build_cmd` runners,
/// denying credential directories, `.env*` reads, deploy CLIs, and local bridge SSRF while
/// allowing normal toolchain execution inside the workspace.
#[must_use]
pub fn build_verify_seatbelt_profile(
    real_home: Option<&Path>,
    blocked_bridge_port: Option<u16>,
) -> String {
    let ports: Vec<u16> = blocked_bridge_port.into_iter().filter(|&p| p > 0).collect();
    build_verify_seatbelt_profile_with_ports(real_home, &ports)
}

fn build_verify_seatbelt_profile_with_ports(
    real_home: Option<&Path>,
    blocked_bridge_ports: &[u16],
) -> String {
    let resolved_home = real_home.map(resolve_sbpl_path);
    let mut rules = vec![
        "(version 1)".to_owned(),
        "(allow default)".to_owned(),
        "(deny file-read* (regex #\"(^|/)\\.env($|\\.)\"))".to_owned(),
        DEPLOY_CLI_DENY_PRIMARY.to_owned(),
        DEPLOY_CLI_DENY_SECONDARY.to_owned(),
    ];

    for &port in blocked_bridge_ports {
        if port > 0 {
            rules.push(format!(
                "(deny network-outbound (remote tcp \"localhost:{port}\"))"
            ));
        }
    }

    if let Some(ref home) = resolved_home {
        for rel in SECRET_SUBPATHS {
            let p = resolve_sbpl_path(&home.join(rel));
            let esc = escape_sbpl_str(&p);
            rules.push(format!(
                "(deny file-read* (subpath \"{esc}\") (literal \"{esc}\"))"
            ));
            rules.push(format!(
                "(deny file-write* (subpath \"{esc}\") (literal \"{esc}\"))"
            ));
        }
    }

    rules.join("\n")
}

/// Wraps a trusted verify/build runner in OS-level secret, bridge-SSRF, and deploy-CLI confinement
/// on macOS (`sandbox-exec`), falling back to [`scrubbed_build_command`] on other platforms.
#[must_use]
pub fn confined_build_command(bin: &Path, cwd: &Path, args: &[OsString]) -> Command {
    #[cfg(target_os = "macos")]
    {
        let sandbox_exec = Path::new("/usr/bin/sandbox-exec");
        if sandbox_exec.is_file() {
            let real_home = home_dir();
            let ports = active_blocked_bridge_ports();
            let profile = build_verify_seatbelt_profile_with_ports(real_home.as_deref(), &ports);
            let mut cmd = scrubbed_build_command(sandbox_exec, cwd);
            cmd.arg("-p").arg(profile).arg("--").arg(bin).args(args);
            return cmd;
        }
    }
    let mut cmd = scrubbed_build_command(bin, cwd);
    cmd.args(args);
    cmd
}

/// Wraps an AI CLI invocation in an OS-level sandbox (`sandbox-exec` on macOS, `bwrap` on Linux),
/// failing closed if the OS sandbox binary is missing.
pub fn confined_ai_command(
    bin: &Path,
    cwd: &Path,
    args: &[OsString],
    mode: &OsSandboxMode<'_>,
) -> Result<Command> {
    validate_sbpl_path_component(bin)?;
    validate_sbpl_path_component(cwd)?;

    let (sandbox_dir, adapter_cfg, extra_dirs, ws_opt) = match mode {
        OsSandboxMode::ReadOnly {
            sandbox_dir,
            extra_read_dirs,
            adapter_config_dir,
        } => (*sandbox_dir, *adapter_config_dir, *extra_read_dirs, None),
        OsSandboxMode::WorkspaceWrite {
            sandbox_dir,
            workspace_root,
            extra_read_dirs,
            adapter_config_dir,
        } => (
            *sandbox_dir,
            *adapter_config_dir,
            *extra_read_dirs,
            Some(*workspace_root),
        ),
    };

    validate_sbpl_path_component(sandbox_dir)?;
    for d in extra_dirs {
        validate_sbpl_path_component(d)?;
    }
    if let Some(ws) = ws_opt {
        validate_sbpl_path_component(ws)?;
    }

    let real_home = home_dir();
    let iso_home = sandbox_dir.join("home");
    let iso_tmp = sandbox_dir.join("tmp");
    let _ = ensure_private_dir(&iso_home);
    let _ = ensure_private_dir(&iso_home.join(".config"));
    let _ = ensure_private_dir(&iso_tmp);

    #[cfg(target_os = "macos")]
    {
        let sandbox_exec = Path::new("/usr/bin/sandbox-exec");
        if !sandbox_exec.is_file() {
            return Err(Error::PolicyViolation(
                "OS sandbox (/usr/bin/sandbox-exec) unavailable on macOS".into(),
            ));
        }
        let profile = build_seatbelt_profile(mode, real_home.as_deref());
        let mut cmd = if adapter_cfg.is_some()
            && let Some(ref rh) = real_home
        {
            // Seatbelt denies all of real_home except the adapter's single config dir.
            let mut c = scrubbed_command_with_home(sandbox_exec, cwd, rh, &iso_tmp);
            c.env("XDG_CONFIG_HOME", iso_home.join(".config"));
            c
        } else {
            scrubbed_command_with_home(sandbox_exec, cwd, &iso_home, &iso_tmp)
        };
        cmd.arg("-p").arg(profile).arg("--").arg(bin).args(args);
        Ok(cmd)
    }

    #[cfg(target_os = "linux")]
    {
        let bwrap = Path::new("bwrap");
        let has_bwrap = std::env::var_os("PATH")
            .map(|p| std::env::split_paths(&p).any(|dir| dir.join("bwrap").is_file()))
            .unwrap_or(false);
        if !has_bwrap {
            return Err(Error::PolicyViolation(
                "OS sandbox (bwrap) unavailable on Linux".into(),
            ));
        }
        let mut cmd = scrubbed_command_with_home(bwrap, cwd, &iso_home, &iso_tmp);
        cmd.args([
            "--die-with-parent",
            "--new-session",
            "--unshare-pid",
            "--ro-bind",
            "/",
            "/",
        ]);
        if let Some(ref rh) = real_home {
            cmd.arg("--tmpfs").arg(rh);
            if let Some(cfg_rel) = adapter_cfg {
                let cfg_path = rh.join(cfg_rel.trim_start_matches('/'));
                if cfg_path.exists() {
                    cmd.arg("--ro-bind").arg(&cfg_path).arg(&cfg_path);
                }
            }
        }
        cmd.arg("--bind").arg(sandbox_dir).arg(sandbox_dir);
        if let Some(ws) = ws_opt {
            cmd.arg("--bind").arg(ws).arg(ws);
        }
        for d in extra_dirs {
            if d.exists() {
                cmd.arg("--ro-bind").arg(d).arg(d);
            }
        }
        cmd.arg("--").arg(bin).args(args);
        Ok(cmd)
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (bin, args, adapter_cfg, ws_opt, extra_dirs, real_home);
        Err(Error::PolicyViolation(
            "OS sandbox unavailable on this platform".into(),
        ))
    }
}

/// Resolves the current user's home directory from `HOME` or `USERPROFILE`.
#[must_use]
pub fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

/// Wraps untrusted runtime telemetry JSON inside explicit boundary tags and strips control bytes
/// to defend against prompt injection from external telemetry strings.
#[must_use]
pub fn wrap_untrusted_json(label: &str, value: &Value) -> String {
    let safe_label = sanitize_text(label, 64);
    let raw = serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".to_owned());
    let cleaned = sanitize_text(&raw, 48_000).replace(
        "</UNTRUSTED_TELEMETRY_JSON>",
        "<\\/UNTRUSTED_TELEMETRY_JSON>",
    );
    format!(
        "<UNTRUSTED_TELEMETRY_JSON label=\"{safe_label}\">\n{cleaned}\n</UNTRUSTED_TELEMETRY_JSON>"
    )
}

/// Strips ASCII control characters (preserving `\n` and `\t`) and truncates cleanly on char bounds.
#[must_use]
pub fn sanitize_text(input: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(input.len().min(max_chars));
    for ch in input.chars() {
        if out.chars().count() >= max_chars {
            break;
        }
        if ch == '\n' || ch == '\t' || !ch.is_control() {
            out.push(ch);
        }
    }
    out
}

/// Executes a prepared `Command` with optional stdin, `kill_on_drop(true)`, bounded stdout/stderr
/// capture, and a hard timeout.
pub async fn run_command_captured(
    mut cmd: Command,
    stdin_payload: Option<&[u8]>,
    timeout: Duration,
) -> Result<(i32, String, String)> {
    cmd.kill_on_drop(true);
    cmd.stdin(if stdin_payload.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    let mut child = cmd.spawn()?;

    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();

    let out_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stdout {
            let mut limited = r.take(MAX_CAPTURE_BYTES as u64);
            let _ = limited.read_to_end(&mut buf).await;
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    let err_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stderr {
            let mut limited = r.take(MAX_CAPTURE_BYTES as u64);
            let _ = limited.read_to_end(&mut buf).await;
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    let stdin_task = stdin_payload.map(|payload| {
        let owned = payload.to_vec();
        let stdin_opt = child.stdin.take();
        tokio::spawn(async move {
            if let Some(mut stdin) = stdin_opt {
                let _ = stdin.write_all(&owned).await;
                let _ = stdin.shutdown().await;
            }
        })
    });

    let wait_res = tokio::time::timeout(timeout, child.wait()).await;
    match wait_res {
        Ok(Ok(status)) => {
            if let Some(t) = stdin_task {
                let _ = t.await;
            }
            let stdout_str = out_task.await.unwrap_or_default();
            let stderr_str = err_task.await.unwrap_or_default();
            Ok((status.code().unwrap_or(-1), stdout_str, stderr_str))
        }
        Ok(Err(e)) => {
            if let Some(t) = stdin_task {
                t.abort();
            }
            Err(Error::Io(e))
        }
        Err(_) => {
            if let Some(t) = stdin_task {
                t.abort();
            }
            let _ = child.kill().await;
            let _ = out_task.await;
            let _ = err_task.await;
            Err(Error::Timeout(timeout.as_secs()))
        }
    }
}

/// Configuration for streaming liveness monitoring and wall-clock timeouts.
#[derive(Clone, Copy, Debug)]
pub struct StreamingWatchdog {
    pub wall_timeout: Duration,
    pub idle_warn: Duration,
    pub heartbeat_interval: Duration,
}

impl Default for StreamingWatchdog {
    fn default() -> Self {
        Self {
            wall_timeout: Duration::from_secs(600),
            idle_warn: Duration::from_secs(90),
            heartbeat_interval: Duration::from_secs(15),
        }
    }
}

/// Incremental heartbeat/progress event emitted while a CLI subprocess runs.
#[derive(Clone, Debug)]
pub struct StreamProgress {
    pub bytes_received: usize,
    pub elapsed_ms: u64,
    pub idle_secs: u64,
    pub is_idle_warning: bool,
    pub snippet: String,
}

/// Executes a `Command` with streaming stdout/stderr capture, liveness heartbeats, dynamic wait
/// extensions (`extra_wait_secs`), and immediate `cancel_rx` termination.
pub async fn run_command_streaming<F>(
    mut cmd: Command,
    stdin_payload: Option<&[u8]>,
    watchdog: StreamingWatchdog,
    mut cancel_rx: tokio::sync::watch::Receiver<bool>,
    extra_wait_secs: Arc<std::sync::atomic::AtomicU64>,
    on_progress: F,
) -> Result<(i32, String, String)>
where
    F: Fn(StreamProgress) + Send + Sync + 'static,
{
    if *cancel_rx.borrow() {
        return Err(Error::Canceled);
    }

    cmd.kill_on_drop(true);
    cmd.stdin(if stdin_payload.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    let mut child = cmd.spawn()?;
    let started = Instant::now();
    let total_bytes = Arc::new(AtomicUsize::new(0));
    let last_activity_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let latest_snippet = Arc::new(Mutex::new(String::new()));

    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();

    let out_bytes = Arc::clone(&total_bytes);
    let out_activity = Arc::clone(&last_activity_ms);
    let out_snippet = Arc::clone(&latest_snippet);
    let out_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let mut chunk = [0_u8; 4096];
        if let Some(ref mut r) = stdout {
            while let Ok(n) = r.read(&mut chunk).await {
                if n == 0 {
                    break;
                }
                let remaining = MAX_CAPTURE_BYTES.saturating_sub(buf.len());
                if remaining > 0 {
                    buf.extend_from_slice(&chunk[..n.min(remaining)]);
                }
                out_bytes.fetch_add(n, Ordering::Relaxed);
                out_activity.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
                if let Ok(mut guard) = out_snippet.lock() {
                    let s = String::from_utf8_lossy(&chunk[..n]);
                    let line = s
                        .lines()
                        .rev()
                        .find(|l| !l.trim().is_empty())
                        .unwrap_or("")
                        .trim();
                    if !line.is_empty() {
                        *guard = sanitize_text(line, 120);
                    }
                }
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    let err_bytes = Arc::clone(&total_bytes);
    let err_activity = Arc::clone(&last_activity_ms);
    let err_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let mut chunk = [0_u8; 4096];
        if let Some(ref mut r) = stderr {
            while let Ok(n) = r.read(&mut chunk).await {
                if n == 0 {
                    break;
                }
                let remaining = MAX_CAPTURE_BYTES.saturating_sub(buf.len());
                if remaining > 0 {
                    buf.extend_from_slice(&chunk[..n.min(remaining)]);
                }
                err_bytes.fetch_add(n, Ordering::Relaxed);
                err_activity.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    let stdin_task = stdin_payload.map(|payload| {
        let owned = payload.to_vec();
        let stdin_opt = child.stdin.take();
        tokio::spawn(async move {
            if let Some(mut stdin) = stdin_opt {
                let _ = stdin.write_all(&owned).await;
                let _ = stdin.shutdown().await;
            }
        })
    });

    let hb_dur = watchdog.heartbeat_interval.max(Duration::from_millis(50));
    let mut ticker = tokio::time::interval(hb_dur);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            wait_res = child.wait() => {
                match wait_res {
                    Ok(status) => {
                        if let Some(t) = stdin_task {
                            let _ = t.await;
                        }
                        let stdout_str = out_task.await.unwrap_or_default();
                        let stderr_str = err_task.await.unwrap_or_default();
                        return Ok((status.code().unwrap_or(-1), stdout_str, stderr_str));
                    }
                    Err(e) => {
                        if let Some(t) = stdin_task {
                            t.abort();
                        }
                        return Err(Error::Io(e));
                    }
                }
            }
            res = cancel_rx.changed() => {
                if res.is_ok() && *cancel_rx.borrow() {
                    if let Some(t) = stdin_task {
                        t.abort();
                    }
                    let _ = child.kill().await;
                    let _ = out_task.await;
                    let _ = err_task.await;
                    return Err(Error::Canceled);
                }
            }
            _ = ticker.tick() => {
                let elapsed = started.elapsed();
                let elapsed_ms = elapsed.as_millis() as u64;
                let last_act = last_activity_ms.load(Ordering::Relaxed);
                let idle_secs = elapsed_ms.saturating_sub(last_act) / 1000;
                let snippet = latest_snippet
                    .lock()
                    .map(|g| g.clone())
                    .unwrap_or_default();
                let is_idle_warning = Duration::from_secs(idle_secs) >= watchdog.idle_warn;

                on_progress(StreamProgress {
                    bytes_received: total_bytes.load(Ordering::Relaxed),
                    elapsed_ms,
                    idle_secs,
                    is_idle_warning,
                    snippet,
                });

                let max_wall = watchdog.wall_timeout
                    + Duration::from_secs(extra_wait_secs.load(Ordering::Relaxed));
                if elapsed >= max_wall {
                    if let Some(t) = stdin_task {
                        t.abort();
                    }
                    let _ = child.kill().await;
                    let _ = out_task.await;
                    let _ = err_task.await;
                    return Err(Error::Timeout(max_wall.as_secs()));
                }
            }
        }
    }
}
