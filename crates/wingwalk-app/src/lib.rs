#![forbid(unsafe_code)]

//! Launchable desktop Studio bootstrap & runtime runner for `wingwalk-app` (`L4`).
//!
//! Architectural invariants:
//! - Owns a SINGLE multi-threaded [`tokio::runtime::Runtime`].
//! - **NEVER calls `rt.enter()` on the main GUI thread** (preventing Tokio nested-runtime panics).
//! - Runs lossless v1 -> v2 config migration check and startup orphan GC (`gc_orphaned_worktrees_and_backups`).
//! - Starts BOTH [`BridgeServer`] and [`StudioShellHost`] (serving bundled `web/dist/studio-ui`,
//!   `web/dist/auth-page`, and dynamic `/studio-config.json`), prints a single machine-parseable
//!   JSON readiness line to stdout, and either runs `--headless` until `Ctrl-C`/`SIGTERM` or spawns
//!   native Swift `wingwalk-helper studio-window --url <shellUrl> --title "Wingwalk Studio"`.

use serde::{Deserialize, Serialize};
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use thiserror::Error;
use wingwalk_auth::{WebAuthnManager, WebAuthnPolicy};
use wingwalk_bridge::{BridgeServer, BridgeServerConfig};
use wingwalk_core::config::WebAuthnMode;
use wingwalk_core::crypto::{SecretBytes, random_hex};
use wingwalk_core::migrate::{MigrationReport, migrate_v1_config_dir};
use wingwalk_core::{Clock, SystemClock};
use wingwalk_platform::SupervisedChild;
use wingwalk_protocol::PROTOCOL_VERSION;
use wingwalk_repair::{
    DEFAULT_BACKUP_TTL_MS, GcReport, SystemProcessLiveness, gc_orphaned_worktrees_and_backups,
};
use wingwalk_sandbox::ensure_private_dir;
use wingwalk_studio::{
    CouncilRunMode, ProjectProfile, StudioActor, StudioActorHandle, StudioRuntimeConfig,
    StudioShellConfig, StudioShellHost,
};

#[derive(Debug, Error)]
pub enum LauncherError {
    #[error("{0}")]
    Usage(String),

    #[error(
        "missing Studio UI asset directory (pass --studio-ui-dir or run `cd web && npm run build`)"
    )]
    MissingStudioAssets,

    #[error("core error: {0}")]
    Core(#[from] wingwalk_core::CoreError),

    #[error("auth error: {0}")]
    Auth(#[from] wingwalk_auth::AuthError),

    #[error("bridge error: {0}")]
    Bridge(#[from] wingwalk_bridge::BridgeError),

    #[error("repair error: {0}")]
    Repair(#[from] wingwalk_repair::RepairError),

    #[error("sandbox error: {0}")]
    Sandbox(#[from] wingwalk_sandbox::SandboxError),

    #[error("platform error: {0}")]
    Platform(#[from] wingwalk_platform::PlatformError),

    #[error("studio error: {0}")]
    Studio(#[from] wingwalk_studio::StudioError),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, LauncherError>;

/// Parsed CLI flags for `wingwalk-app` and `wingwalk app`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppLaunchArgs {
    pub workspace: PathBuf,
    pub bridge_port: u16,
    pub shell_port: u16,
    pub studio_ui_dir: Option<PathBuf>,
    pub auth_page_dir: Option<PathBuf>,
    pub council_mode: CouncilRunMode,
    pub webauthn_mode: WebAuthnMode,
    pub allow_mutations: bool,
    pub headless: bool,
    pub config_dir: Option<PathBuf>,
}

impl Default for AppLaunchArgs {
    fn default() -> Self {
        Self {
            workspace: PathBuf::from("."),
            bridge_port: 0,
            shell_port: 0,
            studio_ui_dir: None,
            auth_page_dir: None,
            council_mode: CouncilRunMode::Sim,
            webauthn_mode: WebAuthnMode::Strict,
            allow_mutations: false,
            headless: false,
            config_dir: None,
        }
    }
}

impl AppLaunchArgs {
    /// Parses CLI arguments (excluding `argv[0]`) into [`AppLaunchArgs`].
    pub fn parse<I, S>(args: I) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let items: Vec<String> = args.into_iter().map(|s| s.as_ref().to_owned()).collect();
        let mut out = Self::default();
        let mut positional_set = false;
        let mut i = 0;

        while i < items.len() {
            match items[i].as_str() {
                "-h" | "--help" => {
                    return Err(LauncherError::Usage(Self::usage_text()));
                }
                "--port" => {
                    i += 1;
                    let raw = items
                        .get(i)
                        .ok_or_else(|| LauncherError::Usage("missing value for --port".into()))?;
                    out.bridge_port = raw
                        .parse::<u16>()
                        .map_err(|_| LauncherError::Usage(format!("invalid --port `{raw}`")))?;
                }
                "--shell-port" => {
                    i += 1;
                    let raw = items.get(i).ok_or_else(|| {
                        LauncherError::Usage("missing value for --shell-port".into())
                    })?;
                    out.shell_port = raw.parse::<u16>().map_err(|_| {
                        LauncherError::Usage(format!("invalid --shell-port `{raw}`"))
                    })?;
                }
                "--studio-ui-dir" => {
                    i += 1;
                    let raw = items.get(i).ok_or_else(|| {
                        LauncherError::Usage("missing value for --studio-ui-dir".into())
                    })?;
                    out.studio_ui_dir = Some(PathBuf::from(raw));
                }
                "--auth-page-dir" => {
                    i += 1;
                    let raw = items.get(i).ok_or_else(|| {
                        LauncherError::Usage("missing value for --auth-page-dir".into())
                    })?;
                    out.auth_page_dir = Some(PathBuf::from(raw));
                }
                "--config-dir" | "--config" => {
                    i += 1;
                    let raw = items.get(i).ok_or_else(|| {
                        LauncherError::Usage("missing value for --config-dir".into())
                    })?;
                    out.config_dir = Some(PathBuf::from(raw));
                }
                "--sim" => out.council_mode = CouncilRunMode::Sim,
                "--live" => out.council_mode = CouncilRunMode::Live,
                "--dev-no-auth" => out.webauthn_mode = WebAuthnMode::Off,
                "--webauthn-mode" => {
                    i += 1;
                    let raw = items.get(i).ok_or_else(|| {
                        LauncherError::Usage("missing value for --webauthn-mode".into())
                    })?;
                    out.webauthn_mode = match raw.to_ascii_lowercase().as_str() {
                        "strict" => WebAuthnMode::Strict,
                        "gates-only" | "gates_only" => WebAuthnMode::GatesOnly,
                        "off" => WebAuthnMode::Off,
                        _ => {
                            return Err(LauncherError::Usage(format!(
                                "invalid --webauthn-mode `{raw}` (expected off|gates-only|strict)"
                            )));
                        }
                    };
                }
                "--allow-mutations" => out.allow_mutations = true,
                "--headless" => out.headless = true,
                psn if psn.starts_with("-psn_") => {
                    // macOS Finder / LaunchServices passes `-psn_<high>_<low>` on double-click.
                }
                other if other.starts_with('-') => {
                    return Err(LauncherError::Usage(format!(
                        "unknown flag `{other}`\n\n{}",
                        Self::usage_text()
                    )));
                }
                pos => {
                    if positional_set {
                        return Err(LauncherError::Usage(format!(
                            "unexpected positional argument `{pos}`"
                        )));
                    }
                    out.workspace = PathBuf::from(pos);
                    positional_set = true;
                }
            }
            i += 1;
        }
        Ok(out)
    }

    #[must_use]
    pub fn usage_text() -> String {
        "Usage: wingwalk-app [workspace_path] [options]\n\
         Options:\n\
           --port <u16>                  Bridge loopback port (default: 0 ephemeral)\n\
           --shell-port <u16>            Studio shell static host port (default: 0 ephemeral)\n\
           --studio-ui-dir <path>        Path to bundled web/dist/studio-ui assets\n\
           --auth-page-dir <path>        Path to bundled web/dist/auth-page assets\n\
           --sim | --live                Council mode (default: --sim)\n\
           --webauthn-mode <mode>        strict | gates-only | off (default: strict)\n\
           --dev-no-auth                 Alias for --webauthn-mode off (local dev/burn-in only)\n\
           --allow-mutations             Allow workspace patch/repair/revert mutations\n\
           --headless                    Run Bridge + StudioShellHost without native macOS window"
            .to_owned()
    }
}

/// Machine-parseable readiness JSON emitted once to stdout when Studio is listening.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioReadinessPayload {
    pub ready: bool,
    pub pid: u32,
    pub bridge_url: String,
    pub shell_url: String,
    pub auth_url: String,
    pub mode: String,
    pub webauthn_mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge_token: Option<String>,
    pub workspace: String,
    pub allow_mutations: bool,
    pub gc_pruned_worktrees: usize,
    pub gc_pruned_backups: usize,
    pub protocol_version: u32,
}

/// Configuration for booting the thin `wingwalk-app` launcher.
#[derive(Clone, Debug)]
pub struct AppLauncherConfig {
    pub workspace_root: PathBuf,
    pub config_dir: PathBuf,
    pub journal_dir: PathBuf,
    pub profile_name: String,
    pub backup_ttl_ms: u64,
    pub council_mode: CouncilRunMode,
}

impl AppLauncherConfig {
    /// Builds default launcher paths rooted under the current user's config directory.
    #[must_use]
    pub fn from_workspace(workspace_root: impl Into<PathBuf>) -> Self {
        let ws = workspace_root.into();
        let cfg_dir = wingwalk_sandbox::home_dir()
            .map(|h| h.join(".config").join("wingwalk"))
            .unwrap_or_else(|| ws.join(".wingwalk"));
        let journal_dir = cfg_dir.join("journal");
        let name = ws
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("Workspace")
            .to_owned();
        Self {
            workspace_root: ws,
            config_dir: cfg_dir,
            journal_dir,
            profile_name: name,
            backup_ttl_ms: DEFAULT_BACKUP_TTL_MS,
            council_mode: CouncilRunMode::Sim,
        }
    }
}

/// Active bootstrapped launcher state holding the single Tokio runtime and [`StudioActorHandle`].
pub struct BootstrappedApp {
    pub runtime: tokio::runtime::Runtime,
    pub studio: StudioActorHandle,
    pub migration: Option<MigrationReport>,
    pub gc_report: GcReport,
}

/// Live running Studio stack (`BridgeServer` + `StudioShellHost` + `StudioActorHandle`) owned by
/// the launcher's single Tokio runtime (with ZERO `rt.enter()` on the calling thread!).
pub struct RunningStudioStack {
    pub runtime: tokio::runtime::Runtime,
    pub studio: StudioActorHandle,
    pub bridge: BridgeServer,
    pub shell: StudioShellHost,
    pub readiness: StudioReadinessPayload,
}

impl RunningStudioStack {
    /// Cleanly shuts down `StudioShellHost` and `BridgeServer`.
    pub fn shutdown(self) {
        self.shell.shutdown();
        self.bridge.shutdown();
        drop(self.studio);
        drop(self.runtime);
    }
}

/// Runs startup v1->v2 migration check + orphan GC, creates a single multi-thread Tokio
/// runtime **without** calling `rt.enter()` on the calling thread, and spawns [`StudioActor`]
/// using `rt.handle().clone()`.
pub fn bootstrap_app(cfg: &AppLauncherConfig, clock: Arc<dyn Clock>) -> Result<BootstrappedApp> {
    let migration = if cfg.config_dir.is_dir() {
        Some(migrate_v1_config_dir(&cfg.config_dir)?)
    } else {
        None
    };

    let gc_report = gc_orphaned_worktrees_and_backups(
        &cfg.workspace_root,
        &cfg.journal_dir,
        cfg.backup_ttl_ms,
        clock.as_ref(),
        &SystemProcessLiveness,
    )?;

    // Single multi-threaded Tokio runtime — NEVER call `rt.enter()` on the main thread!
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?;

    let profile = ProjectProfile::local(
        "default",
        &cfg.profile_name,
        &cfg.workspace_root,
        &cfg.journal_dir,
    );
    let actor = StudioActor::with_council_mode(profile, clock, cfg.council_mode)?;
    let rt_handle = runtime.handle().clone();
    let studio = StudioActorHandle::spawn(actor, &rt_handle);

    Ok(BootstrappedApp {
        runtime,
        studio,
        migration,
        gc_report,
    })
}

/// Convenience production bootstrap using [`SystemClock`].
pub fn bootstrap_default(workspace_root: impl Into<PathBuf>) -> Result<BootstrappedApp> {
    let cfg = AppLauncherConfig::from_workspace(workspace_root);
    bootstrap_app(&cfg, Arc::new(SystemClock))
}

/// Auto-discovers bundled `web/dist/<subdir>` or macOS `.app/Contents/Resources/<subdir>`.
#[must_use]
pub fn discover_web_asset_dir(
    explicit: Option<&Path>,
    workspace: &Path,
    subdir: &str,
) -> Option<PathBuf> {
    let exe_path = std::env::current_exe().ok();
    let cwd = std::env::current_dir().ok();
    let home = wingwalk_sandbox::home_dir();
    discover_web_asset_dir_with_exe(
        explicit,
        exe_path.as_deref(),
        cwd.as_deref(),
        workspace,
        home.as_deref(),
        subdir,
    )
}

#[must_use]
fn discover_web_asset_dir_with_exe(
    explicit: Option<&Path>,
    exe_path: Option<&Path>,
    cwd: Option<&Path>,
    workspace: &Path,
    home: Option<&Path>,
    subdir: &str,
) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return p.is_dir().then(|| p.to_path_buf());
    }
    let mut candidates = Vec::new();
    if let Some(exe) = exe_path
        && let Some(exe_dir) = exe.parent()
    {
        // macOS .app/Contents/MacOS/Wingwalk -> ../Resources/<subdir>
        candidates.push(exe_dir.join("../Resources").join(subdir));
        // Dev build target/debug|release -> ../../web/dist/<subdir>
        candidates.push(exe_dir.join("../../web/dist").join(subdir));
    }
    if let Some(dir) = cwd {
        candidates.push(dir.join("web/dist").join(subdir));
    }
    candidates.push(workspace.join("web/dist").join(subdir));
    if let Some(h) = home {
        candidates.push(
            h.join("Applications/Wingwalk.app/Contents/Resources")
                .join(subdir),
        );
    }
    candidates.push(PathBuf::from("/Applications/Wingwalk.app/Contents/Resources").join(subdir));

    candidates
        .into_iter()
        .find(|p| p.is_dir() && p.join("index.html").is_file())
}

/// Resolves the effective workspace directory, gracefully falling back to `home_dir()` when
/// launched without an explicit workspace argument from `/` or an unwritable working directory
/// (such as macOS Finder / LaunchServices double-click launches).
#[must_use]
pub fn resolve_effective_workspace(
    requested: &Path,
    cwd: Option<&Path>,
    home: Option<&Path>,
) -> PathBuf {
    if requested != Path::new(".") {
        return requested.to_path_buf();
    }
    if let Some(dir) = cwd
        && is_usable_default_workspace(dir)
    {
        return dir.to_path_buf();
    }
    if let Some(h) = home
        && h.is_dir()
    {
        return h.to_path_buf();
    }
    cwd.map(Path::to_path_buf)
        .unwrap_or_else(|| requested.to_path_buf())
}

fn is_usable_default_workspace(dir: &Path) -> bool {
    if dir == Path::new("/") || !dir.is_dir() {
        return false;
    }
    let Ok(meta) = std::fs::metadata(dir) else {
        return false;
    };
    if meta.permissions().readonly() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if meta.permissions().mode() & 0o222 == 0 {
            return false;
        }
        Command::new("/bin/test")
            .arg("-w")
            .arg(dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Auto-discovers the compiled SwiftPM `wingwalk-helper` binary.
#[must_use]
pub fn discover_helper_binary(workspace: &Path) -> Option<PathBuf> {
    if let Some(found) = wingwalk_platform::locate_wingwalk_helper() {
        return Some(found);
    }
    let mut candidates = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("swift/WingwalkHelper/.build/release/wingwalk-helper"));
        candidates.push(cwd.join("swift/WingwalkHelper/.build/debug/wingwalk-helper"));
    }
    candidates.push(workspace.join("swift/WingwalkHelper/.build/release/wingwalk-helper"));
    candidates.push(workspace.join("swift/WingwalkHelper/.build/debug/wingwalk-helper"));
    candidates.into_iter().find(|p| p.is_file())
}

/// Starts the full live Studio stack (`BridgeServer` + `StudioShellHost` + `StudioActor`) on the
/// owned Tokio runtime without entering the runtime on the caller's thread.
pub fn start_studio_stack(
    args: &AppLaunchArgs,
    clock: Arc<dyn Clock>,
) -> Result<RunningStudioStack> {
    let effective_ws = resolve_effective_workspace(
        &args.workspace,
        std::env::current_dir().ok().as_deref(),
        wingwalk_sandbox::home_dir().as_deref(),
    );
    let canon_ws = std::fs::canonicalize(&effective_ws).unwrap_or(effective_ws);
    let mut cfg = AppLauncherConfig::from_workspace(&canon_ws);
    if let Some(ref custom_cfg_dir) = args.config_dir {
        cfg.config_dir = custom_cfg_dir.clone();
        cfg.journal_dir = custom_cfg_dir.join("journal");
    }
    cfg.council_mode = args.council_mode;
    ensure_private_dir(&cfg.config_dir)?;

    let studio_ui_root =
        discover_web_asset_dir(args.studio_ui_dir.as_deref(), &canon_ws, "studio-ui")
            .ok_or(LauncherError::MissingStudioAssets)?;
    let auth_page_root =
        discover_web_asset_dir(args.auth_page_dir.as_deref(), &canon_ws, "auth-page");

    let boot = bootstrap_app(&cfg, clock.clone())?;
    let gc_pruned_worktrees = boot.gc_report.pruned_worktrees.len();
    let gc_pruned_backups = boot.gc_report.pruned_backups.len();

    let webauthn_mode_label = match args.webauthn_mode {
        WebAuthnMode::Strict => "strict",
        WebAuthnMode::GatesOnly => "gates-only",
        WebAuthnMode::Off => "off",
    };
    let token_str = format!("wwb-{}", random_hex(24));
    let bridge_token = SecretBytes::new(token_str.as_bytes().to_vec());

    let webauthn = Arc::new(WebAuthnManager::with_clock(
        WebAuthnPolicy {
            mode: args.webauthn_mode,
            keys_path: cfg.config_dir.join("keys.toml"),
            ..Default::default()
        },
        clock,
    )?);

    let effective_mode = boot.studio.council_mode().as_str().to_owned();
    let bridge_bind = SocketAddr::from(([127, 0, 0, 1], args.bridge_port));
    let shell_bind = SocketAddr::from(([127, 0, 0, 1], args.shell_port));
    let service = boot.studio.bridge_service();
    let frame_slot = boot.studio.frame_slot();
    let ws_display = canon_ws.display().to_string();
    let dev_token_opt = (args.webauthn_mode == WebAuthnMode::Off).then_some(token_str);
    let readiness_token = dev_token_opt.clone();

    // Run async server startup on the background runtime via a dedicated scope so the main
    // thread NEVER calls `rt.enter()`.
    let rt_handle = boot.runtime.handle().clone();
    let (bridge, shell) = std::thread::scope(|scope| {
        let jh = scope.spawn(move || {
            rt_handle.block_on(async move {
                // 1. Pre-bind shell listener to learn exact ephemeral shell port first so
                //    BridgeServer can allowlist ONLY this exact Studio origin (zero wildcard CORS!).
                let shell_listener = tokio::net::TcpListener::bind(shell_bind).await?;
                let shell_addr = shell_listener.local_addr()?;
                let shell_origin_127 = format!("http://127.0.0.1:{}", shell_addr.port());
                let shell_origin_localhost = format!("http://localhost:{}", shell_addr.port());
                let auth_url = format!("{shell_origin_127}/auth");

                // 2. Start BridgeServer allowlisting the exact StudioShellHost origins.
                let bridge = BridgeServer::start(
                    BridgeServerConfig {
                        bind_addr: bridge_bind,
                        bridge_token,
                        allow_origins: vec![shell_origin_127.clone(), shell_origin_localhost],
                        allow_mutations: args.allow_mutations,
                        ..Default::default()
                    },
                    service,
                    webauthn,
                )
                .await?;
                let bridge_url = bridge.base_url().to_owned();

                // 3. Start StudioShellHost serving bundled studio-ui, auth-page, and /studio-config.json!
                let runtime_config = StudioRuntimeConfig {
                    bridge_url,
                    auth_url,
                    mode: effective_mode,
                    webauthn_mode: webauthn_mode_label.to_owned(),
                    dev_token: dev_token_opt,
                    workspace: ws_display,
                    allow_mutations: args.allow_mutations,
                    protocol_version: PROTOCOL_VERSION,
                };
                let shell = StudioShellHost::start_with_listener(
                    shell_listener,
                    StudioShellConfig {
                        bind_addr: shell_addr,
                        studio_ui_root,
                        auth_page_root,
                    },
                    Some(runtime_config),
                    frame_slot,
                )
                .await?;

                Ok::<(BridgeServer, StudioShellHost), LauncherError>((bridge, shell))
            })
        });
        jh.join()
            .unwrap_or_else(|_| Err(LauncherError::Usage("startup thread panicked".into())))
    })?;

    let shell_url = shell.origin_url();
    let auth_url = format!("{shell_url}/auth");
    let bridge_url = bridge.base_url().to_owned();
    let readiness = StudioReadinessPayload {
        ready: true,
        pid: std::process::id(),
        bridge_url,
        shell_url,
        auth_url,
        mode: boot.studio.council_mode().as_str().to_owned(),
        webauthn_mode: webauthn_mode_label.to_owned(),
        bridge_token: readiness_token,
        workspace: canon_ws.display().to_string(),
        allow_mutations: args.allow_mutations,
        gc_pruned_worktrees,
        gc_pruned_backups,
        protocol_version: PROTOCOL_VERSION,
    };

    Ok(RunningStudioStack {
        runtime: boot.runtime,
        studio: boot.studio,
        bridge,
        shell,
        readiness,
    })
}

/// Full production entry point shared by `wingwalk-app` and `wingwalk app`.
pub fn run_app(args: AppLaunchArgs) -> Result<()> {
    if args.webauthn_mode == WebAuthnMode::Off {
        eprintln!(
            "WARNING: --webauthn-mode off / --dev-no-auth active (local development / burn-in only)"
        );
    }

    let stack = start_studio_stack(&args, Arc::new(SystemClock))?;

    let ready_line = serde_json::to_string(&stack.readiness)?;
    println!("{ready_line}");
    let _ = std::io::stdout().flush();

    let shell_url = stack.readiness.shell_url.clone();
    let workspace_path = PathBuf::from(&stack.readiness.workspace);

    if args.headless {
        wait_for_shutdown_signal(&stack.runtime);
    } else if let Some(helper_bin) = discover_helper_binary(&workspace_path) {
        let mut cmd = Command::new(&helper_bin);
        cmd.args([
            "studio-window",
            "--url",
            &shell_url,
            "--title",
            "Wingwalk Studio",
        ]);
        let mut child = SupervisedChild::spawn(cmd)?;
        wait_for_window_or_signal(&stack.runtime, &mut child);
        drop(child);
    } else {
        eprintln!("wingwalk-helper not found; serving Studio at {shell_url} until Ctrl-C");
        wait_for_shutdown_signal(&stack.runtime);
    }

    stack.shutdown();
    Ok(())
}

fn wait_for_shutdown_signal(rt: &tokio::runtime::Runtime) {
    let handle = rt.handle().clone();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            handle.block_on(async {
                #[cfg(unix)]
                {
                    use tokio::signal::unix::{SignalKind, signal};
                    if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
                        tokio::select! {
                            _ = tokio::signal::ctrl_c() => {}
                            _ = sigterm.recv() => {}
                        }
                        return;
                    }
                }
                let _ = tokio::signal::ctrl_c().await;
            });
        });
    });
}

fn wait_for_window_or_signal(rt: &tokio::runtime::Runtime, child: &mut SupervisedChild) {
    let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();
    let handle = rt.handle().clone();
    handle.spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
                let _ = tx.send(());
                return;
            }
        }
        let _ = tokio::signal::ctrl_c().await;
        let _ = tx.send(());
    });

    loop {
        if rx.try_recv().is_ok() {
            break;
        }
        match child.child_mut().map(std::process::Child::try_wait) {
            Some(Ok(Some(_status))) => break,
            Some(Ok(None)) => std::thread::sleep(std::time::Duration::from_millis(100)),
            _ => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use wingwalk_core::clock::MockClock;

    #[test]
    fn launcher_owns_single_runtime_never_enters_main_thread_and_runs_migration_and_gc() {
        let root = std::env::temp_dir().join(format!("ww-app-boot-{}", random_hex(8)));
        let ws = root.join("workspace");
        let cfg_dir = root.join("config");
        let journal_dir = root.join("journal");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::write(
            cfg_dir.join("wingwalk.toml"),
            "[wingwalk]\nworkspace = \".\"\n",
        )
        .unwrap();

        let cfg = AppLauncherConfig {
            workspace_root: ws,
            config_dir: cfg_dir.clone(),
            journal_dir,
            profile_name: "BootTest".into(),
            backup_ttl_ms: DEFAULT_BACKUP_TTL_MS,
            council_mode: CouncilRunMode::Sim,
        };
        let clock = Arc::new(MockClock::new(1_767_225_600_000));
        let app = bootstrap_app(&cfg, clock).unwrap();

        // CRITICAL INVARIANT: Main thread MUST NOT have entered the Tokio runtime!
        assert!(
            tokio::runtime::Handle::try_current().is_err(),
            "wingwalk-app MUST NOT call rt.enter() on the main GUI thread"
        );

        let mig = app.migration.as_ref().expect("migration report");
        assert_eq!(mig.migrated_files.len(), 1);

        let snap = app.studio.snapshot_latest();
        assert_eq!(snap.active_profile_name, "BootTest");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parses_launch_flags_and_starts_live_headless_stack_without_entering_main_thread() {
        let parsed = AppLaunchArgs::parse([
            "/tmp/ws",
            "--port",
            "0",
            "--shell-port",
            "0",
            "--sim",
            "--dev-no-auth",
            "--allow-mutations",
            "--headless",
        ])
        .unwrap();
        assert_eq!(parsed.workspace, PathBuf::from("/tmp/ws"));
        assert_eq!(parsed.council_mode, CouncilRunMode::Sim);
        assert_eq!(parsed.webauthn_mode, WebAuthnMode::Off);
        assert!(parsed.allow_mutations);
        assert!(parsed.headless);

        let root = std::env::temp_dir().join(format!("ww-app-stack-{}", random_hex(8)));
        let ws = root.join("ws");
        let ui = root.join("studio-ui");
        let auth = root.join("auth-page");
        let cfg_dir = root.join("cfg");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&ui).unwrap();
        fs::create_dir_all(&auth).unwrap();
        fs::write(
            ui.join("index.html"),
            "<!doctype html><div id='root'></div>",
        )
        .unwrap();
        fs::write(
            auth.join("index.html"),
            "<!doctype html><div id='auth'></div>",
        )
        .unwrap();

        let args = AppLaunchArgs {
            workspace: ws,
            bridge_port: 0,
            shell_port: 0,
            studio_ui_dir: Some(ui),
            auth_page_dir: Some(auth),
            council_mode: CouncilRunMode::Sim,
            webauthn_mode: WebAuthnMode::Off,
            allow_mutations: true,
            headless: true,
            config_dir: Some(cfg_dir),
        };
        let clock = Arc::new(MockClock::new(1_767_225_600_000));
        let stack = start_studio_stack(&args, clock).unwrap();

        assert!(
            tokio::runtime::Handle::try_current().is_err(),
            "main thread must STILL not have entered Tokio runtime after stack start"
        );
        assert!(stack.readiness.ready);
        assert!(stack.readiness.bridge_url.starts_with("http://127.0.0.1:"));
        assert!(stack.readiness.shell_url.starts_with("http://127.0.0.1:"));
        assert!(stack.readiness.auth_url.ends_with("/auth"));
        assert_eq!(stack.readiness.protocol_version, PROTOCOL_VERSION);

        stack.shutdown();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ignores_macos_launchservices_psn_flags_and_handles_finder_cwd_fallback() {
        let parsed = AppLaunchArgs::parse([
            "-psn_0_1234567",
            "--headless",
            "--sim",
            "--webauthn-mode",
            "off",
        ])
        .unwrap();
        assert_eq!(parsed.workspace, PathBuf::from("."));
        assert!(parsed.headless);
        assert_eq!(parsed.webauthn_mode, WebAuthnMode::Off);

        let root = std::env::temp_dir().join(format!("ww-app-finder-{}", random_hex(8)));
        let fake_home = root.join("home");
        let writable_cwd = root.join("project");
        let readonly_cwd = root.join("readonly");
        fs::create_dir_all(&fake_home).unwrap();
        fs::create_dir_all(&writable_cwd).unwrap();
        fs::create_dir_all(&readonly_cwd).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&readonly_cwd, fs::Permissions::from_mode(0o555)).unwrap();
        }

        // Finder launches with cwd = "/" -> MUST fall back to home_dir().
        assert_eq!(
            resolve_effective_workspace(Path::new("."), Some(Path::new("/")), Some(&fake_home)),
            fake_home
        );
        // Unwritable cwd -> MUST fall back to home_dir().
        #[cfg(unix)]
        assert_eq!(
            resolve_effective_workspace(Path::new("."), Some(&readonly_cwd), Some(&fake_home)),
            fake_home
        );
        // Normal writable cwd -> preserved.
        assert_eq!(
            resolve_effective_workspace(Path::new("."), Some(&writable_cwd), Some(&fake_home)),
            writable_cwd
        );
        // Explicit workspace arg -> always respected even when cwd = "/".
        assert_eq!(
            resolve_effective_workspace(&writable_cwd, Some(Path::new("/")), Some(&fake_home)),
            writable_cwd
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = fs::set_permissions(&readonly_cwd, fs::Permissions::from_mode(0o755));
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn discovers_bundle_relative_studio_ui_and_auth_page_from_app_exe() {
        let root = std::env::temp_dir().join(format!("ww-app-bundle-{}", random_hex(8)));
        let macos_dir = root.join("Wingwalk.app/Contents/MacOS");
        let res_ui = root.join("Wingwalk.app/Contents/Resources/studio-ui");
        let res_auth = root.join("Wingwalk.app/Contents/Resources/auth-page");
        let fake_home = root.join("home");
        fs::create_dir_all(&macos_dir).unwrap();
        fs::create_dir_all(&res_ui).unwrap();
        fs::create_dir_all(&res_auth).unwrap();
        fs::create_dir_all(&fake_home).unwrap();
        fs::write(res_ui.join("index.html"), "<!doctype html>").unwrap();
        fs::write(res_auth.join("index.html"), "<!doctype html>").unwrap();
        let fake_exe = macos_dir.join("Wingwalk");
        fs::write(&fake_exe, b"").unwrap();

        let found_ui = discover_web_asset_dir_with_exe(
            None,
            Some(&fake_exe),
            Some(Path::new("/")),
            &fake_home,
            Some(&fake_home),
            "studio-ui",
        )
        .expect("bundle-relative studio-ui");
        assert_eq!(
            fs::canonicalize(&found_ui).unwrap(),
            fs::canonicalize(&res_ui).unwrap()
        );

        let found_auth = discover_web_asset_dir_with_exe(
            None,
            Some(&fake_exe),
            Some(Path::new("/")),
            &fake_home,
            Some(&fake_home),
            "auth-page",
        )
        .expect("bundle-relative auth-page");
        assert_eq!(
            fs::canonicalize(&found_auth).unwrap(),
            fs::canonicalize(&res_auth).unwrap()
        );

        let _ = fs::remove_dir_all(&root);
    }
}
