#![forbid(unsafe_code)]

use crate::config::{
    SiteTarget, StackPreset, WebAuthnMode, WingwalkConfig, detect_stack, stack_defaults,
};
use crate::council::{CliCouncilBackend, CliDiscovery, CouncilBackend, SeatSpec, SimulatedBackend};
use crate::hud::capture_os_interactive;
use crate::repair::{WingwalkRuntime, verify_git_signed_head};
use crate::sandbox::{
    set_private_file_permissions, unique_private_capture_path, write_private_file,
};
use crate::subject::{CalloutSubject, DeliberationMode};
use crate::ui::{CalloutUiState, begin_frame, render_overlay, voice_mic_button, watch_me_button};
use crate::vision::VisualAttachment;
use crate::{Error, Result};
use eframe::egui::{
    self, Align, Color32, CornerRadius, Frame, Layout, Margin, Pos2, Rect, RichText, Sense, Stroke,
    Vec2,
};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc;

const LAST_CONFIG_MARKER: &str = ".studio-last-config";

/// Top-level sections in the Wingwalk Desktop Control Center.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StudioTab {
    #[default]
    Setup,
    QuickFix,
    Safety,
}

/// Snapshot of local Git + YubiKey SSH signing readiness displayed on the Security tab.
#[derive(Clone, Debug, Default)]
pub struct GitSafetySnapshot {
    pub checked: bool,
    pub gpg_format_ssh: bool,
    pub gpgsign_enabled: bool,
    pub fido2_program_ok: bool,
    pub head_signed_ok: bool,
    pub summary: String,
}

/// Minimal display summary for an enrolled hardware key.
#[derive(Clone, Debug)]
pub struct KeyDisplayItem {
    pub id: String,
    pub label: String,
    pub aaguid_hex: String,
    pub sign_count: u32,
}

/// Interactive state for the Wingwalk Desktop Control Center GUI.
pub struct StudioState {
    pub active_tab: StudioTab,
    pub config: WingwalkConfig,
    pub config_path: PathBuf,
    pub project_dir_draft: String,
    pub website_url_draft: String,
    pub extension_id_draft: String,
    pub key_label_draft: String,
    pub quick_prompt_draft: String,
    pub bridge_port_draft: String,
    pub bridge_port_conflict: Option<u16>,
    pub available_profiles: Vec<PathBuf>,
    pub dark_mode: bool,
    theme_applied_dark: Option<bool>,
    pending_folder_pick: Option<mpsc::Receiver<Option<PathBuf>>>,
    pub detected_stack: StackPreset,
    pub detected_seats: Vec<SeatSpec>,
    pub enrolled_keys: Vec<KeyDisplayItem>,
    pub git_audit: GitSafetySnapshot,
    pub banner_notice: Option<(bool, String)>,
    pub runtime: WingwalkRuntime,
    pub ui_state: CalloutUiState,
    pub force_sim: bool,
    #[cfg(feature = "bridge")]
    pub bridge_handle: Option<crate::bridge::BridgeHandle>,
    #[cfg(feature = "bridge")]
    pub bridge_url: Option<String>,
    pub extension_dir: Option<PathBuf>,
}

impl StudioState {
    /// Builds a [`StudioState`] from config, optional config save path, and simulation toggle.
    pub fn new(
        mut config: WingwalkConfig,
        config_path: Option<PathBuf>,
        force_sim: bool,
    ) -> Result<Self> {
        let resolved_path = config_path.unwrap_or_else(default_studio_config_path);
        let ws = config.wingwalk.workspace.clone();
        let detected_stack = detect_stack(&ws);
        let discovery = CliDiscovery::detect();
        let detected_seats = config.resolve_seats(&discovery);

        let project_dir_draft = ws.to_string_lossy().into_owned();
        let website_url_draft = extract_primary_origin(&config);
        let bridge_port_draft = config.bridge.port.to_string();

        let runtime = build_runtime_for_config(&config, &discovery, &detected_seats, force_sim)?;
        let ui_state = CalloutUiState {
            show_launcher_bubble: false,
            dock_corner: config.bubble.corner,
            bubble_label: config.bubble.label.clone(),
            routing: config.wingwalk.routing.clone(),
            deliberation_mode: config.wingwalk.deliberation,
            watch_config: config.watch.clone(),
            voice_config: config.voice.clone(),
            ..Default::default()
        };

        if config.sites.is_empty() && website_url_draft.starts_with("http") {
            let (exts, verify_cmd, build_cmd) = stack_defaults(detected_stack);
            config.sites.push(SiteTarget {
                name: "default".to_owned(),
                origins: vec![website_url_draft.clone()],
                workspace: ws,
                allowed_extensions: if config.repair.allowed_extensions.is_empty() {
                    exts
                } else {
                    config.repair.allowed_extensions.clone()
                },
                verify_cmd: config.repair.verify_cmd.clone().or(verify_cmd),
                build_cmd: config.repair.build_cmd.clone().or(build_cmd),
                deploy_cmd: config.repair.deploy_cmd.clone(),
                isolated_worktree: config.repair.isolated_worktree,
                require_diff_approval: config.repair.require_diff_approval,
                require_signed_head: config.repair.require_signed_head,
                allowed_signers_path: config.repair.allowed_signers_path.clone(),
                ..Default::default()
            });
        }

        let mut st = Self {
            active_tab: StudioTab::Setup,
            config,
            config_path: resolved_path,
            project_dir_draft,
            website_url_draft,
            extension_id_draft: String::new(),
            key_label_draft: "YubiKey Primary".to_owned(),
            quick_prompt_draft: String::new(),
            bridge_port_draft,
            bridge_port_conflict: None,
            available_profiles: discover_config_profiles(),
            dark_mode: true,
            theme_applied_dark: None,
            pending_folder_pick: None,
            detected_stack,
            detected_seats,
            enrolled_keys: Vec::new(),
            git_audit: GitSafetySnapshot::default(),
            banner_notice: None,
            runtime,
            ui_state,
            force_sim,
            #[cfg(feature = "bridge")]
            bridge_handle: None,
            #[cfg(feature = "bridge")]
            bridge_url: None,
            extension_dir: locate_extension_dir(),
        };
        st.refresh_keys();
        Ok(st)
    }

    /// Creates a headless-test-friendly state using simulated backend without touching user files.
    pub fn simulated_for_tests(workspace: impl AsRef<Path>, cfg_path: PathBuf) -> Result<Self> {
        let mut cfg = WingwalkConfig::detect_or_load(workspace.as_ref());
        cfg.wingwalk.mode = "sim".to_owned();
        Self::new(cfg, Some(cfg_path), true)
    }

    /// Refreshes enrolled hardware security keys from disk / active bridge.
    pub fn refresh_keys(&mut self) {
        #[cfg(feature = "webauthn")]
        {
            let policy = self.config.to_webauthn_policy();
            if let Ok(mgr) = crate::webauthn::WebAuthnManager::new(policy) {
                self.enrolled_keys = mgr
                    .enrolled_keys()
                    .into_iter()
                    .map(|k| KeyDisplayItem {
                        id: k.id,
                        label: k.label,
                        aaguid_hex: k.aaguid_hex,
                        sign_count: k.sign_count,
                    })
                    .collect();
            }
        }
    }

    /// Refreshes local Git hardware signing audit state.
    pub fn refresh_git_audit(&mut self) {
        let repo = &self.config.wingwalk.workspace;
        let git_cfg = |key: &str| -> String {
            std::process::Command::new("git")
                .arg("-C")
                .arg(repo)
                .args(["config", "--get", key])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
                .unwrap_or_default()
        };
        let fmt_ssh = git_cfg("gpg.format") == "ssh";
        let sign_on = git_cfg("commit.gpgsign") == "true";
        let prog = git_cfg("gpg.ssh.program");
        let prog_ok =
            !prog.is_empty() && prog != "/usr/bin/ssh-keygen" && Path::new(&prog).exists();
        let signers = self
            .config
            .repair
            .allowed_signers_path
            .clone()
            .unwrap_or_else(|| {
                crate::sandbox::home_dir()
                    .unwrap_or_else(|| PathBuf::from("."))
                    .join(".config/wingwalk/allowed_signers")
            });
        let head_res = verify_git_signed_head(repo, signers.exists().then_some(signers.as_path()));
        let head_ok = head_res.is_ok();
        let summary = match head_res {
            Ok(()) if fmt_ssh && sign_on && prog_ok => {
                "All Git hardware-signing checks passed.".to_owned()
            }
            Ok(()) => "HEAD is signed, but repo Git defaults still need updating.".to_owned(),
            Err(e) => format!("HEAD check: {e}"),
        };
        self.git_audit = GitSafetySnapshot {
            checked: true,
            gpg_format_ssh: fmt_ssh,
            gpgsign_enabled: sign_on,
            fido2_program_ok: prog_ok,
            head_signed_ok: head_ok,
            summary,
        };
    }

    /// Saves updated settings atomically (`0o600`) to `self.config_path`.
    pub fn save_config(&mut self) -> Result<()> {
        let trimmed_ws = self.project_dir_draft.trim();
        if !trimmed_ws.is_empty() {
            self.config.wingwalk.workspace = PathBuf::from(trimmed_ws);
        }
        let ws = self.config.wingwalk.workspace.clone();
        self.detected_stack = detect_stack(&ws);

        let port_raw = self.bridge_port_draft.trim();
        if port_raw.is_empty() {
            self.config.bridge.port = 0;
            self.bridge_port_draft = "0".to_owned();
        } else {
            let parsed_port = port_raw.parse::<u16>().map_err(|_| {
                Error::Config(
                    "Bridge port must be a number between 0 and 65535 (0 = automatic free port)."
                        .into(),
                )
            })?;
            self.config.bridge.port = parsed_port;
        }

        let url = self
            .website_url_draft
            .trim()
            .trim_end_matches('/')
            .to_owned();
        if url.starts_with("http://") || url.starts_with("https://") {
            if !self
                .config
                .bridge
                .allow_origins
                .iter()
                .any(|o| o.eq_ignore_ascii_case(&url))
            {
                self.config.bridge.allow_origins.push(url.clone());
            }
            if let Some(first) = self.config.sites.first_mut() {
                first.workspace = ws;
                if !first.origins.iter().any(|o| o.eq_ignore_ascii_case(&url)) {
                    first.origins.push(url.clone());
                }
            } else {
                let (exts, verify_cmd, build_cmd) = stack_defaults(self.detected_stack);
                self.config.sites.push(SiteTarget {
                    name: "primary".to_owned(),
                    origins: vec![url.clone()],
                    workspace: ws,
                    allowed_extensions: exts,
                    verify_cmd,
                    build_cmd,
                    isolated_worktree: true,
                    require_diff_approval: true,
                    ..Default::default()
                });
            }
            #[cfg(feature = "bridge")]
            if let Some(ref handle) = self.bridge_handle {
                let _ = handle.allow_origin(&url);
            }
        }

        let body = self.config.to_toml_pretty()?;
        let parent = self
            .config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let tmp = parent.join(format!(".config-tmp-{}.toml", crate::crypto::random_hex(8)));
        write_private_file(&tmp, body.as_bytes())?;
        set_private_file_permissions(&tmp)?;
        fs::rename(&tmp, &self.config_path)?;
        set_private_file_permissions(&self.config_path)?;

        if is_inside_studio_config_dir(&self.config_path) {
            let _ = remember_last_profile(&self.config_path);
            self.available_profiles = discover_config_profiles();
        }

        let discovery = CliDiscovery::detect();
        self.detected_seats = self.config.resolve_seats(&discovery);
        self.runtime = build_runtime_for_config(
            &self.config,
            &discovery,
            &self.detected_seats,
            self.force_sim,
        )?;
        self.banner_notice = Some((
            true,
            format!("Settings saved safely to {}", self.config_path.display()),
        ));
        Ok(())
    }

    /// Switches to another trusted configuration profile on disk, optionally restarting the bridge.
    pub fn switch_profile(
        &mut self,
        path: PathBuf,
        tokio_handle: Option<&tokio::runtime::Handle>,
    ) -> Result<()> {
        let cfg = WingwalkConfig::load_trusted(&path)?;
        #[cfg(feature = "bridge")]
        let was_running = self.bridge_handle.is_some();
        #[cfg(feature = "bridge")]
        if was_running {
            self.stop_bridge();
        }

        let ws = cfg.wingwalk.workspace.clone();
        self.detected_stack = detect_stack(&ws);
        let discovery = CliDiscovery::detect();
        self.detected_seats = cfg.resolve_seats(&discovery);
        self.project_dir_draft = ws.to_string_lossy().into_owned();
        self.website_url_draft = extract_primary_origin(&cfg);
        self.bridge_port_draft = cfg.bridge.port.to_string();
        self.bridge_port_conflict = None;
        self.runtime = build_runtime_for_config(&cfg, &discovery, &self.detected_seats, self.force_sim)?;
        self.ui_state.dock_corner = cfg.bubble.corner;
        self.ui_state.bubble_label = cfg.bubble.label.clone();
        self.ui_state.routing = cfg.wingwalk.routing.clone();
        self.ui_state.deliberation_mode = cfg.wingwalk.deliberation;
        self.ui_state.watch_config = cfg.watch.clone();
        self.ui_state.voice_config = cfg.voice.clone();
        self.config = cfg;
        self.config_path = path.clone();
        self.git_audit = GitSafetySnapshot::default();
        self.refresh_keys();

        if is_inside_studio_config_dir(&path) {
            let _ = remember_last_profile(&path);
        }

        #[cfg(feature = "bridge")]
        if was_running && let Some(h) = tokio_handle {
            self.start_bridge(h);
            return Ok(());
        }
        #[cfg(not(feature = "bridge"))]
        let _ = tokio_handle;

        let name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("profile");
        self.banner_notice = Some((true, format!("Switched to profile \"{name}\".")));
        Ok(())
    }

    #[cfg(feature = "bridge")]
    /// Starts or restarts the local bridge server using an existing Tokio runtime handle.
    pub fn start_bridge(&mut self, tokio_handle: &tokio::runtime::Handle) {
        if self.bridge_handle.is_some() {
            return;
        }
        self.bridge_port_conflict = None;
        let cfg = self.config.clone();
        let requested_port = cfg.bridge.port;
        let force_sim = self.force_sim;
        match tokio_handle.block_on(crate::bridge::start_bridge_server(cfg, None, force_sim)) {
            Ok(h) => {
                self.bridge_url = Some(h.localhost_url());
                self.bridge_handle = Some(h);
                self.bridge_port_conflict = None;
                self.banner_notice = Some((
                    true,
                    "Wingwalk bridge is live and protecting your workspace.".to_owned(),
                ));
            }
            Err(e) => {
                let msg = e.to_string();
                if is_addr_in_use_msg(&msg) {
                    self.bridge_port_conflict = Some(requested_port);
                    self.banner_notice = Some((
                        false,
                        format!(
                            "Port {requested_port} is already in use (another Wingwalk bridge may already be running). Start on a free port or retry."
                        ),
                    ));
                } else {
                    self.banner_notice = Some((false, format!("Could not start bridge: {e}")));
                }
            }
        }
    }

    #[cfg(feature = "bridge")]
    /// Starts the local bridge on an ephemeral OS-assigned port (`0`) without overwriting saved config.
    pub fn start_bridge_on_free_port(&mut self, tokio_handle: &tokio::runtime::Handle) {
        if self.bridge_handle.is_some() {
            return;
        }
        let mut cfg = self.config.clone();
        cfg.bridge.port = 0;
        let force_sim = self.force_sim;
        match tokio_handle.block_on(crate::bridge::start_bridge_server(cfg, None, force_sim)) {
            Ok(h) => {
                let live_url = h.localhost_url();
                self.bridge_url = Some(live_url.clone());
                self.bridge_handle = Some(h);
                self.bridge_port_conflict = None;
                self.banner_notice = Some((
                    true,
                    format!("Wingwalk bridge started on free port ({live_url})."),
                ));
            }
            Err(e) => {
                self.banner_notice = Some((false, format!("Could not start bridge on free port: {e}")));
            }
        }
    }

    #[cfg(feature = "bridge")]
    /// Stops the active bridge server if running.
    pub fn stop_bridge(&mut self) {
        if let Some(h) = self.bridge_handle.take() {
            h.shutdown();
        }
        self.bridge_url = None;
        self.bridge_port_conflict = None;
        self.banner_notice = Some((true, "Local bridge paused.".to_owned()));
    }

    /// Returns `(completed_steps, total_steps)` across the 4 guided setup milestones.
    #[must_use]
    pub fn setup_progress(&self) -> (usize, usize) {
        let step1 = Path::new(self.project_dir_draft.trim()).is_dir();
        let step2 =
            self.config.webauthn.mode == WebAuthnMode::Off || !self.enrolled_keys.is_empty();
        let step3 = !self.config.bridge.extension_ids.is_empty();
        #[cfg(feature = "bridge")]
        let step4 = self.bridge_handle.is_some();
        #[cfg(not(feature = "bridge"))]
        let step4 = true;
        let done =
            usize::from(step1) + usize::from(step2) + usize::from(step3) + usize::from(step4);
        (done, 4)
    }

    fn spawn_folder_picker(&mut self) {
        if self.pending_folder_pick.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.pending_folder_pick = Some(rx);
        std::thread::spawn(move || {
            let picked = pick_folder_native();
            let _ = tx.send(picked);
        });
    }

    fn poll_folder_picker(&mut self, ctx: &egui::Context) {
        let Some(ref rx) = self.pending_folder_pick else {
            return;
        };
        match rx.try_recv() {
            Ok(Some(path)) => {
                self.project_dir_draft = path.to_string_lossy().into_owned();
                self.detected_stack = detect_stack(&path);
                self.pending_folder_pick = None;
                ctx.request_repaint();
            }
            Ok(None) => {
                self.pending_folder_pick = None;
                ctx.request_repaint();
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.pending_folder_pick = None;
            }
            Err(mpsc::TryRecvError::Empty) => {
                ctx.request_repaint_after(std::time::Duration::from_millis(100));
            }
        }
    }
}

fn is_addr_in_use_msg(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("address already in use")
        || lower.contains("addrinuse")
        || lower.contains("os error 48")
        || lower.contains("os error 98")
}

fn extract_primary_origin(config: &WingwalkConfig) -> String {
    config
        .bridge
        .allow_origins
        .first()
        .cloned()
        .or_else(|| {
            config
                .sites
                .first()
                .and_then(|s| s.origins.first().cloned())
        })
        .unwrap_or_else(|| "https://".to_owned())
}

fn default_studio_config_dir() -> PathBuf {
    crate::sandbox::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".config/wingwalk")
}

fn default_studio_config_path() -> PathBuf {
    default_studio_config_dir().join("default.toml")
}

fn is_inside_studio_config_dir(path: &Path) -> bool {
    path.parent()
        .is_some_and(|parent| parent == default_studio_config_dir())
}

fn remember_last_profile(path: &Path) -> Result<()> {
    let dir = default_studio_config_dir();
    let marker = dir.join(LAST_CONFIG_MARKER);
    let tmp = dir.join(format!(".last-cfg-{}", crate::crypto::random_hex(6)));
    write_private_file(&tmp, path.to_string_lossy().as_bytes())?;
    set_private_file_permissions(&tmp)?;
    fs::rename(&tmp, &marker)?;
    set_private_file_permissions(&marker)?;
    Ok(())
}

/// Discovers trusted `.toml` profile files inside `~/.config/wingwalk/`.
#[must_use]
pub fn discover_config_profiles() -> Vec<PathBuf> {
    let dir = default_studio_config_dir();
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut profiles: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.extension().is_some_and(|ext| ext == "toml")
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| !n.starts_with('.'))
                && fs::symlink_metadata(p).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
        })
        .collect();
    profiles.sort();
    profiles
}

/// Loads the user's preferred standalone Control Center config from `~/.config/wingwalk/`.
///
/// Precedence:
/// 1. `~/.config/wingwalk/.studio-last-config` (if pointing to a valid trusted `.toml`)
/// 2. `~/.config/wingwalk/default.toml`
/// 3. Most recently modified trusted `*.toml` in `~/.config/wingwalk/`
/// 4. Synthesized defaults targeting `$HOME` with path `~/.config/wingwalk/default.toml`
#[must_use]
pub fn load_standalone_studio_config() -> (WingwalkConfig, PathBuf) {
    let dir = default_studio_config_dir();
    let marker = dir.join(LAST_CONFIG_MARKER);
    if let Ok(raw) = fs::read_to_string(&marker) {
        let candidate = PathBuf::from(raw.trim());
        if candidate.is_file()
            && let Ok(cfg) = WingwalkConfig::load_trusted(&candidate)
        {
            return (cfg, candidate);
        }
    }

    let default_path = dir.join("default.toml");
    if default_path.is_file()
        && let Ok(cfg) = WingwalkConfig::load_trusted(&default_path)
    {
        return (cfg, default_path);
    }

    let mut profiles = discover_config_profiles();
    profiles.sort_by_key(|p| {
        fs::metadata(p)
            .and_then(|m| m.modified())
            .ok()
            .map(std::cmp::Reverse)
    });
    for p in profiles {
        if let Ok(cfg) = WingwalkConfig::load_trusted(&p) {
            return (cfg, p);
        }
    }

    let home = crate::sandbox::home_dir().unwrap_or_else(|| PathBuf::from("."));
    (WingwalkConfig::detect_or_load(home), default_path)
}

fn locate_extension_dir() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe()
        && let Some(macos_dir) = exe.parent()
        && let Some(contents_dir) = macos_dir.parent()
    {
        let bundled = contents_dir.join("Resources/extension");
        if bundled.join("manifest.json").is_file() {
            return Some(bundled);
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        let direct = cwd.join("extension");
        if direct.join("manifest.json").is_file() {
            return Some(direct);
        }
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("extension");
    if manifest_dir.join("manifest.json").is_file() {
        return Some(manifest_dir);
    }
    None
}

fn open_with_os(target: &str) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("/usr/bin/open")
            .arg(target)
            .spawn()?;
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        std::process::Command::new("xdg-open").arg(target).spawn()?;
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = target;
        Err(Error::Config(
            "Opening browser/folder automatically is supported on macOS and Linux".into(),
        ))
    }
}

fn reveal_in_finder(path: &Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let mut cmd = std::process::Command::new("/usr/bin/open");
        if path.exists() {
            cmd.arg("-R").arg(path);
        } else if let Some(parent) = path.parent() {
            cmd.arg(parent);
        }
        cmd.spawn()?;
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let target = path.parent().unwrap_or(path);
        open_with_os(&target.to_string_lossy())
    }
}

fn pick_folder_native() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("/usr/bin/osascript")
            .args([
                "-e",
                r#"POSIX path of (choose folder with prompt "Select your project folder")"#,
            ])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let raw = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if raw.is_empty() {
            None
        } else {
            let trimmed = raw.trim_end_matches('/');
            let pb = if trimmed.is_empty() {
                PathBuf::from("/")
            } else {
                PathBuf::from(trimmed)
            };
            Some(pb)
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

fn build_runtime_for_config(
    config: &WingwalkConfig,
    discovery: &CliDiscovery,
    seats: &[SeatSpec],
    force_sim: bool,
) -> Result<WingwalkRuntime> {
    let use_live = !force_sim
        && !config.wingwalk.mode.eq_ignore_ascii_case("sim")
        && seats.iter().any(|s| s.enabled);

    let backend: Arc<dyn CouncilBackend> = if use_live {
        Arc::new(CliCouncilBackend::with_seats(
            discovery.clone(),
            seats.to_vec(),
        ))
    } else {
        Arc::new(SimulatedBackend::default())
    };
    let mut policy = config.to_repair_policy();
    if !use_live {
        policy.execute_cargo = false;
        policy.auto_relaunch = false;
    }
    WingwalkRuntime::new(backend, policy).map(|rt| {
        rt.with_timeouts(
            [
                config.council.fast_timeout_secs,
                config.council.collaborate_timeout_secs,
                config.council.murderboard_timeout_secs,
            ],
            config.council.checkin_warn_secs,
            config.council.heartbeat_secs,
        )
    })
}

fn stack_label(preset: StackPreset) -> &'static str {
    match preset {
        StackPreset::Auto | StackPreset::Rust => "Rust",
        StackPreset::Node => "Web / Node.js",
        StackPreset::Python => "Python",
        StackPreset::Swift => "Apple / Swift",
        StackPreset::Go => "Go",
        StackPreset::Custom => "Custom Project",
    }
}

// ---------------------------------------------------------------------------
// Procedural App Icon (Window Icon + macOS AppIcon.icns source)
// ---------------------------------------------------------------------------

fn dist_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let pax = px - ax;
    let pay = py - ay;
    let bax = bx - ax;
    let bay = by - ay;
    let denom = bax * bax + bay * bay;
    let h = if denom > 1e-6 {
        ((pax * bax + pay * bay) / denom).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let dx = pax - bax * h;
    let dy = pay - bay * h;
    (dx * dx + dy * dy).sqrt()
}

fn squircle_sdf(nx: f32, ny: f32, half: f32, power: f32) -> f32 {
    let ax = (nx.abs() / half).powf(power);
    let ay = (ny.abs() / half).powf(power);
    (ax + ay).powf(1.0 / power) * half - half
}

/// Renders a crisp anti-aliased RGBA app icon of `size x size` pixels.
#[must_use]
pub fn render_app_icon_rgba(size: u32) -> Vec<u8> {
    let s = size.max(4) as usize;
    let mut out = vec![0u8; s * s * 4];
    let inv = 1.0 / (s as f32);

    for y in 0..s {
        for x in 0..s {
            let mut acc_r = 0.0f32;
            let mut acc_g = 0.0f32;
            let mut acc_b = 0.0f32;
            let mut acc_a = 0.0f32;

            for sy in 0..2 {
                for sx in 0..2 {
                    let u = (x as f32 + (sx as f32 + 0.5) * 0.5) * inv * 2.0 - 1.0;
                    let v = (y as f32 + (sy as f32 + 0.5) * 0.5) * inv * 2.0 - 1.0;

                    let d_box = squircle_sdf(u, v, 0.84, 4.4);
                    let aa = (1.5 * inv * 2.0).max(0.008);
                    let mask = ((-d_box / aa) + 0.5).clamp(0.0, 1.0);
                    if mask <= 0.001 {
                        continue;
                    }

                    // Deep obsidian-navy vertical gradient + subtle upper glow
                    let t = ((v + 0.84) / 1.68).clamp(0.0, 1.0);
                    let glow = (1.0 - ((u * u + (v + 0.15) * (v + 0.15)).sqrt() / 0.85)).clamp(0.0, 1.0);
                    let mut r = 11.0 + t * 8.0 + glow * 14.0;
                    let mut g = 18.0 + t * 14.0 + glow * 28.0;
                    let mut b = 36.0 + t * 24.0 + glow * 64.0;

                    // Subtle rim highlight
                    let rim = (1.0 - (d_box + 0.016).abs() / 0.016).clamp(0.0, 1.0);
                    let top_rim = (1.0 - t * 0.75).clamp(0.25, 1.0);
                    r += rim * 38.0 * top_rim;
                    g += rim * 58.0 * top_rim;
                    b += rim * 96.0 * top_rim;

                    // Stylized twin-wing / delta emblem
                    let d_wing_top_l = dist_segment(u, v, -0.48, 0.12, 0.0, -0.34);
                    let d_wing_top_r = dist_segment(u, v, 0.0, -0.34, 0.48, 0.12);
                    let d_wing_low_l = dist_segment(u, v, -0.34, 0.34, 0.0, 0.02);
                    let d_wing_low_r = dist_segment(u, v, 0.0, 0.02, 0.34, 0.34);

                    let d_primary = d_wing_top_l.min(d_wing_top_r) - 0.085;
                    let d_secondary = d_wing_low_l.min(d_wing_low_r) - 0.068;

                    let m1 = ((-d_primary / aa) + 0.5).clamp(0.0, 1.0);
                    let m2 = ((-d_secondary / aa) + 0.5).clamp(0.0, 1.0);

                    if m2 > 0.0 {
                        let c2_r = 56.0;
                        let c2_g = 189.0;
                        let c2_b = 248.0;
                        r = r * (1.0 - m2) + c2_r * m2;
                        g = g * (1.0 - m2) + c2_g * m2;
                        b = b * (1.0 - m2) + c2_b * m2;
                    }
                    if m1 > 0.0 {
                        let grad = ((0.35 - v) / 0.7).clamp(0.0, 1.0);
                        let c1_r = 59.0 + grad * 130.0;
                        let c1_g = 130.0 + grad * 98.0;
                        let c1_b = 246.0 + grad * 9.0;
                        r = r * (1.0 - m1) + c1_r * m1;
                        g = g * (1.0 - m1) + c1_g * m1;
                        b = b * (1.0 - m1) + c1_b * m1;
                    }

                    acc_r += r * mask;
                    acc_g += g * mask;
                    acc_b += b * mask;
                    acc_a += mask;
                }
            }

            let idx = (y * s + x) * 4;
            if acc_a > 0.001 {
                out[idx] = (acc_r / acc_a).round().clamp(0.0, 255.0) as u8;
                out[idx + 1] = (acc_g / acc_a).round().clamp(0.0, 255.0) as u8;
                out[idx + 2] = (acc_b / acc_a).round().clamp(0.0, 255.0) as u8;
                out[idx + 3] = ((acc_a * 0.25) * 255.0).round().clamp(0.0, 255.0) as u8;
            }
        }
    }
    out
}

/// Builds the 64x64 window icon for `eframe::ViewportBuilder::with_icon`.
#[must_use]
pub fn build_window_icon() -> egui::IconData {
    egui::IconData {
        rgba: render_app_icon_rgba(64),
        width: 64,
        height: 64,
    }
}

// ---------------------------------------------------------------------------
// Design System & Theme Pinning
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct StudioPalette {
    canvas_bg: Color32,
    sidebar_bg: Color32,
    surface: Color32,
    surface_alt: Color32,
    input_bg: Color32,
    border: Color32,
    border_strong: Color32,
    text_primary: Color32,
    text_secondary: Color32,
    text_muted: Color32,
    accent: Color32,
    accent_hover: Color32,
    accent_soft: Color32,
    accent_fg: Color32,
    success: Color32,
    success_soft: Color32,
    success_fg: Color32,
    warning: Color32,
    warning_soft: Color32,
    warning_fg: Color32,
    danger: Color32,
    danger_soft: Color32,
    danger_fg: Color32,
    btn_secondary_bg: Color32,
    btn_secondary_hover: Color32,
}

impl StudioPalette {
    const fn dark() -> Self {
        Self {
            canvas_bg: Color32::from_rgb(11, 15, 25),
            sidebar_bg: Color32::from_rgb(15, 21, 34),
            surface: Color32::from_rgb(20, 27, 42),
            surface_alt: Color32::from_rgb(27, 36, 56),
            input_bg: Color32::from_rgb(13, 18, 30),
            border: Color32::from_rgb(43, 56, 82),
            border_strong: Color32::from_rgb(66, 84, 118),
            text_primary: Color32::from_rgb(241, 245, 249),
            text_secondary: Color32::from_rgb(203, 213, 225),
            text_muted: Color32::from_rgb(148, 163, 184),
            accent: Color32::from_rgb(59, 130, 246),
            accent_hover: Color32::from_rgb(96, 165, 250),
            accent_soft: Color32::from_rgb(23, 39, 71),
            accent_fg: Color32::from_rgb(147, 197, 253),
            success: Color32::from_rgb(34, 197, 94),
            success_soft: Color32::from_rgb(16, 46, 36),
            success_fg: Color32::from_rgb(134, 239, 172),
            warning: Color32::from_rgb(245, 158, 11),
            warning_soft: Color32::from_rgb(51, 36, 15),
            warning_fg: Color32::from_rgb(253, 224, 71),
            danger: Color32::from_rgb(239, 68, 68),
            danger_soft: Color32::from_rgb(52, 20, 26),
            danger_fg: Color32::from_rgb(254, 202, 202),
            btn_secondary_bg: Color32::from_rgb(30, 41, 59),
            btn_secondary_hover: Color32::from_rgb(44, 58, 82),
        }
    }

    const fn light() -> Self {
        Self {
            canvas_bg: Color32::from_rgb(244, 246, 250),
            sidebar_bg: Color32::from_rgb(236, 240, 247),
            surface: Color32::from_rgb(255, 255, 255),
            surface_alt: Color32::from_rgb(248, 250, 252),
            input_bg: Color32::from_rgb(255, 255, 255),
            border: Color32::from_rgb(209, 218, 230),
            border_strong: Color32::from_rgb(168, 181, 200),
            text_primary: Color32::from_rgb(15, 23, 42),
            text_secondary: Color32::from_rgb(51, 65, 85),
            text_muted: Color32::from_rgb(100, 116, 139),
            accent: Color32::from_rgb(37, 99, 235),
            accent_hover: Color32::from_rgb(29, 78, 216),
            accent_soft: Color32::from_rgb(230, 239, 254),
            accent_fg: Color32::from_rgb(29, 78, 216),
            success: Color32::from_rgb(22, 163, 74),
            success_soft: Color32::from_rgb(226, 247, 234),
            success_fg: Color32::from_rgb(21, 128, 61),
            warning: Color32::from_rgb(217, 119, 6),
            warning_soft: Color32::from_rgb(254, 243, 224),
            warning_fg: Color32::from_rgb(161, 82, 7),
            danger: Color32::from_rgb(220, 38, 38),
            danger_soft: Color32::from_rgb(254, 232, 232),
            danger_fg: Color32::from_rgb(153, 27, 27),
            btn_secondary_bg: Color32::from_rgb(238, 242, 248),
            btn_secondary_hover: Color32::from_rgb(224, 231, 241),
        }
    }

    const fn for_mode(dark_mode: bool) -> Self {
        if dark_mode {
            Self::dark()
        } else {
            Self::light()
        }
    }
}

fn build_visuals(pal: StudioPalette, dark_mode: bool) -> egui::Visuals {
    let mut v = if dark_mode {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };
    v.panel_fill = pal.canvas_bg;
    v.window_fill = pal.surface;
    v.faint_bg_color = pal.surface_alt;
    v.extreme_bg_color = pal.input_bg;
    v.override_text_color = Some(pal.text_primary);
    v.selection.bg_fill = pal.accent_soft;
    v.selection.stroke = Stroke::new(1.0, pal.accent);

    v.widgets.noninteractive.bg_fill = pal.surface;
    v.widgets.noninteractive.weak_bg_fill = pal.surface_alt;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, pal.border);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, pal.text_secondary);
    v.widgets.noninteractive.corner_radius = CornerRadius::same(8);

    v.widgets.inactive.bg_fill = pal.btn_secondary_bg;
    v.widgets.inactive.weak_bg_fill = pal.btn_secondary_bg;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, pal.border);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, pal.text_primary);
    v.widgets.inactive.corner_radius = CornerRadius::same(8);

    v.widgets.hovered.bg_fill = pal.btn_secondary_hover;
    v.widgets.hovered.weak_bg_fill = pal.btn_secondary_hover;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, pal.border_strong);
    v.widgets.hovered.fg_stroke = Stroke::new(1.5, pal.text_primary);
    v.widgets.hovered.corner_radius = CornerRadius::same(8);

    v.widgets.active.bg_fill = pal.accent_soft;
    v.widgets.active.weak_bg_fill = pal.accent_soft;
    v.widgets.active.bg_stroke = Stroke::new(1.5, pal.accent);
    v.widgets.active.fg_stroke = Stroke::new(1.5, pal.text_primary);
    v.widgets.active.corner_radius = CornerRadius::same(8);

    v.widgets.open.bg_fill = pal.surface_alt;
    v.widgets.open.weak_bg_fill = pal.surface_alt;
    v.widgets.open.bg_stroke = Stroke::new(1.0, pal.accent);
    v.widgets.open.fg_stroke = Stroke::new(1.0, pal.text_primary);
    v.widgets.open.corner_radius = CornerRadius::same(8);

    v
}

/// Pins `egui` theme & visuals so macOS system Light/Dark changes never invert Control Center contrast.
pub fn apply_studio_theme(ctx: &egui::Context, dark_mode: bool) {
    let dark_v = build_visuals(StudioPalette::dark(), true);
    let light_v = build_visuals(StudioPalette::light(), false);
    ctx.set_visuals_of(egui::Theme::Dark, dark_v);
    ctx.set_visuals_of(egui::Theme::Light, light_v);
    ctx.set_theme(if dark_mode {
        egui::Theme::Dark
    } else {
        egui::Theme::Light
    });

    ctx.style_mut(|style| {
        style.spacing.item_spacing = Vec2::new(10.0, 8.0);
        style.spacing.button_padding = Vec2::new(14.0, 7.0);
        style.spacing.window_margin = Margin::same(16);
        style.spacing.interact_size.y = 32.0;
        style.text_styles.insert(
            egui::TextStyle::Heading,
            egui::FontId::proportional(20.0),
        );
        style
            .text_styles
            .insert(egui::TextStyle::Body, egui::FontId::proportional(13.0));
        style
            .text_styles
            .insert(egui::TextStyle::Button, egui::FontId::proportional(13.0));
        style
            .text_styles
            .insert(egui::TextStyle::Small, egui::FontId::proportional(11.5));
        style
            .text_styles
            .insert(egui::TextStyle::Monospace, egui::FontId::monospace(12.0));
    });
}

// ---------------------------------------------------------------------------
// Reusable UI Primitives
// ---------------------------------------------------------------------------

fn paint_wingwalk_mark(ui: &mut egui::Ui, pal: StudioPalette, size: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same((size * 0.26) as u8), pal.accent_soft);
    p.rect_stroke(
        rect,
        CornerRadius::same((size * 0.26) as u8),
        Stroke::new(1.0, pal.accent.gamma_multiply(0.55)),
        egui::StrokeKind::Inside,
    );

    let c = rect.center();
    let r = size * 0.28;
    p.line_segment(
        [Pos2::new(c.x - r, c.y + r * 0.25), Pos2::new(c.x, c.y - r * 0.72)],
        Stroke::new(2.2, pal.accent_fg),
    );
    p.line_segment(
        [Pos2::new(c.x, c.y - r * 0.72), Pos2::new(c.x + r, c.y + r * 0.25)],
        Stroke::new(2.2, pal.accent_fg),
    );
    p.line_segment(
        [Pos2::new(c.x - r * 0.65, c.y + r * 0.72), Pos2::new(c.x, c.y + r * 0.05)],
        Stroke::new(1.8, pal.accent),
    );
    p.line_segment(
        [Pos2::new(c.x, c.y + r * 0.05), Pos2::new(c.x + r * 0.65, c.y + r * 0.72)],
        Stroke::new(1.8, pal.accent),
    );
}

fn paint_nav_icon(painter: &egui::Painter, center: Pos2, tab: StudioTab, col: Color32) {
    match tab {
        StudioTab::Setup => {
            painter.circle_stroke(center, 6.0, Stroke::new(1.5, col));
            painter.circle_filled(center, 2.0, col);
        }
        StudioTab::QuickFix => {
            painter.line_segment(
                [Pos2::new(center.x - 5.0, center.y + 5.0), Pos2::new(center.x + 5.0, center.y - 5.0)],
                Stroke::new(1.8, col),
            );
            painter.circle_filled(Pos2::new(center.x + 4.5, center.y - 4.5), 2.2, col);
        }
        StudioTab::Safety => {
            let pts = vec![
                Pos2::new(center.x, center.y - 6.5),
                Pos2::new(center.x + 5.5, center.y - 3.5),
                Pos2::new(center.x + 4.2, center.y + 3.0),
                Pos2::new(center.x, center.y + 6.5),
                Pos2::new(center.x - 4.2, center.y + 3.0),
                Pos2::new(center.x - 5.5, center.y - 3.5),
            ];
            painter.add(egui::Shape::closed_line(pts, Stroke::new(1.5, col)));
        }
    }
}

fn status_pill(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32, border: Color32) {
    Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(9, 3))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(11.5).strong().color(fg));
        });
}

fn primary_btn(ui: &mut egui::Ui, pal: StudioPalette, label: &str) -> egui::Response {
    let btn = egui::Button::new(RichText::new(label).size(13.0).strong().color(Color32::WHITE))
        .fill(pal.accent)
        .stroke(Stroke::new(1.0, pal.accent_hover))
        .corner_radius(CornerRadius::same(8))
        .min_size(Vec2::new(0.0, 34.0));
    ui.add(btn)
}

fn secondary_btn(ui: &mut egui::Ui, pal: StudioPalette, label: &str) -> egui::Response {
    let btn = egui::Button::new(RichText::new(label).size(12.5).strong().color(pal.text_primary))
        .fill(pal.btn_secondary_bg)
        .stroke(Stroke::new(1.0, pal.border))
        .corner_radius(CornerRadius::same(8))
        .min_size(Vec2::new(0.0, 34.0));
    ui.add(btn)
}

fn subtle_btn(ui: &mut egui::Ui, pal: StudioPalette, label: &str) -> egui::Response {
    let btn = egui::Button::new(RichText::new(label).size(11.5).color(pal.text_secondary))
        .fill(pal.surface_alt)
        .stroke(Stroke::new(1.0, pal.border))
        .corner_radius(CornerRadius::same(7))
        .min_size(Vec2::new(0.0, 28.0));
    ui.add(btn)
}

fn full_width_card<R>(
    ui: &mut egui::Ui,
    pal: StudioPalette,
    border_override: Option<Color32>,
    body: impl FnOnce(&mut egui::Ui) -> R,
) -> R {
    let border = border_override.unwrap_or(pal.border);
    Frame::new()
        .fill(pal.surface)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(18))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            body(ui)
        })
        .inner
}

fn card_header(
    ui: &mut egui::Ui,
    pal: StudioPalette,
    badge_text: &str,
    title: &str,
    done: bool,
    neutral_badge: bool,
) {
    ui.horizontal_wrapped(|ui| {
        let (fg, bg, border) = if neutral_badge {
            (pal.accent_fg, pal.accent_soft, pal.accent.gamma_multiply(0.45))
        } else if done {
            (pal.success_fg, pal.success_soft, pal.success.gamma_multiply(0.5))
        } else {
            (pal.accent_fg, pal.accent_soft, pal.accent.gamma_multiply(0.5))
        };
        status_pill(ui, badge_text, fg, bg, border);
        ui.add_space(2.0);
        ui.label(
            RichText::new(title)
                .size(15.5)
                .strong()
                .color(pal.text_primary),
        );
    });
}

fn styled_singleline(
    ui: &mut egui::Ui,
    pal: StudioPalette,
    value: &mut String,
    hint: &str,
    width: f32,
) -> egui::Response {
    Frame::new()
        .fill(pal.input_bg)
        .stroke(Stroke::new(1.0, pal.border_strong))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(10, 7))
        .show(ui, |ui| {
            ui.add(
                egui::TextEdit::singleline(value)
                    .frame(false)
                    .desired_width((width - 20.0).max(80.0))
                    .text_color(pal.text_primary)
                    .hint_text(RichText::new(hint).color(pal.text_muted)),
            )
        })
        .inner
}

fn option_card(
    ui: &mut egui::Ui,
    pal: StudioPalette,
    selected: bool,
    title: &str,
    subtitle: &str,
    min_width: f32,
) -> bool {
    let bg = if selected { pal.accent_soft } else { pal.surface_alt };
    let border = if selected { pal.accent } else { pal.border };
    let resp = Frame::new()
        .fill(bg)
        .stroke(Stroke::new(if selected { 1.5 } else { 1.0 }, border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            ui.set_min_width(min_width);
            ui.horizontal(|ui| {
                let (dot_rect, _) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                let p = ui.painter();
                let center = dot_rect.center();
                p.circle_stroke(
                    center,
                    6.5,
                    Stroke::new(1.5, if selected { pal.accent } else { pal.border_strong }),
                );
                if selected {
                    p.circle_filled(center, 3.5, pal.accent);
                }
                ui.label(
                    RichText::new(title)
                        .size(13.0)
                        .strong()
                        .color(pal.text_primary),
                );
            });
            ui.add_space(4.0);
            ui.label(
                RichText::new(subtitle)
                    .size(11.5)
                    .color(pal.text_muted),
            );
        })
        .response
        .interact(Sense::click());
    resp.clicked()
}

// ---------------------------------------------------------------------------
// Main Control Center Render Entry
// ---------------------------------------------------------------------------

/// Renders the full Wingwalk Control Center UI into any [`egui::Context`].
pub fn render_studio_ui(
    ctx: &egui::Context,
    state: &mut StudioState,
    tokio_handle: Option<&tokio::runtime::Handle>,
) {
    if state.theme_applied_dark != Some(state.dark_mode) {
        apply_studio_theme(ctx, state.dark_mode);
        state.theme_applied_dark = Some(state.dark_mode);
    }
    state.poll_folder_picker(ctx);

    let pal = StudioPalette::for_mode(state.dark_mode);
    let screen_w = ctx.screen_rect().width();
    let compact_layout = screen_w < 760.0;

    begin_frame(ctx, &state.runtime, &state.ui_state);

    if compact_layout {
        render_compact_top_nav(ctx, state, pal, tokio_handle);
    } else {
        render_sidebar(ctx, state, pal, tokio_handle);
    }

    let margin_x = if compact_layout { 16 } else { 28 };
    let margin_y = if compact_layout { 16 } else { 22 };
    egui::CentralPanel::default()
        .frame(
            Frame::new()
                .fill(pal.canvas_bg)
                .inner_margin(Margin::symmetric(margin_x, margin_y)),
        )
        .show(ctx, |ui| {
            let avail_w = ui.available_width();
            let col_w = avail_w.min(820.0);
            let pad_left = ((avail_w - col_w) * 0.5).max(0.0);

            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        if pad_left > 0.0 {
                            ui.add_space(pad_left);
                        }
                        ui.vertical(|ui| {
                            ui.set_width(col_w);
                            render_page_header(ui, state, pal);
                            render_banner_notice(ui, state, pal, tokio_handle);
                            ui.add_space(12.0);
                            match state.active_tab {
                                StudioTab::Setup => {
                                    render_setup_tab(ui, ctx, state, pal, compact_layout);
                                }
                                StudioTab::QuickFix => render_quick_fix_tab(ui, state, pal),
                                StudioTab::Safety => render_safety_tab(ui, ctx, state, pal),
                            }
                            ui.add_space(12.0);
                        });
                    });
                });
        });

    let app_ctx = json!({
        "surface": "wingwalk_studio",
        "workspace": state.config.wingwalk.workspace,
    });
    render_overlay(ctx, &state.runtime, &mut state.ui_state, &app_ctx);
}

fn render_sidebar(
    ctx: &egui::Context,
    state: &mut StudioState,
    pal: StudioPalette,
    tokio_handle: Option<&tokio::runtime::Handle>,
) {
    let (done_steps, total_steps) = state.setup_progress();
    egui::SidePanel::left("studio_sidebar")
        .exact_width(236.0)
        .resizable(false)
        .frame(
            Frame::new()
                .fill(pal.sidebar_bg)
                .stroke(Stroke::new(1.0, pal.border))
                .inner_margin(Margin::same(16)),
        )
        .show(ctx, |ui| {
            // Brand lockup
            ui.horizontal(|ui| {
                paint_wingwalk_mark(ui, pal, 34.0);
                ui.add_space(2.0);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 1.0;
                    ui.label(
                        RichText::new("Wingwalk")
                            .size(16.0)
                            .strong()
                            .color(pal.text_primary),
                    );
                    ui.label(
                        RichText::new("Control Center")
                            .size(11.5)
                            .color(pal.text_muted),
                    );
                });
            });

            // Profile switcher when profiles exist
            if !state.available_profiles.is_empty() {
                ui.add_space(14.0);
                ui.label(
                    RichText::new("PROFILE")
                        .size(10.5)
                        .strong()
                        .color(pal.text_muted),
                );
                ui.add_space(4.0);
                let current_name = state
                    .config_path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("default")
                    .to_owned();
                let mut chosen: Option<PathBuf> = None;
                egui::ComboBox::from_id_salt("studio_profile_combo")
                    .width(ui.available_width())
                    .selected_text(RichText::new(&current_name).size(12.5).color(pal.text_primary))
                    .show_ui(ui, |ui| {
                        for path in &state.available_profiles {
                            let label = path
                                .file_stem()
                                .and_then(|s| s.to_str())
                                .unwrap_or("profile");
                            let selected = *path == state.config_path;
                            if ui.selectable_label(selected, label).clicked() && !selected {
                                chosen = Some(path.clone());
                            }
                        }
                    });
                if let Some(p) = chosen
                    && let Err(e) = state.switch_profile(p, tokio_handle)
                {
                    state.banner_notice = Some((false, format!("Failed to load profile: {e}")));
                }
            }

            ui.add_space(16.0);
            ui.label(
                RichText::new("NAVIGATION")
                    .size(10.5)
                    .strong()
                    .color(pal.text_muted),
            );
            ui.add_space(6.0);

            sidebar_nav_item(
                ui,
                pal,
                &mut state.active_tab,
                StudioTab::Setup,
                "Overview & Setup",
                Some(format!("{done_steps}/{total_steps}")),
            );
            ui.add_space(4.0);
            sidebar_nav_item(
                ui,
                pal,
                &mut state.active_tab,
                StudioTab::QuickFix,
                "Quick Fix",
                None,
            );
            ui.add_space(4.0);
            let key_badge = if state.enrolled_keys.is_empty() {
                None
            } else {
                Some(state.enrolled_keys.len().to_string())
            };
            sidebar_nav_item(
                ui,
                pal,
                &mut state.active_tab,
                StudioTab::Safety,
                "Security & Keys",
                key_badge,
            );

            // Bottom-anchored bridge card + theme toggle
            ui.with_layout(Layout::bottom_up(Align::LEFT), |ui| {
                ui.horizontal(|ui| {
                    let theme_label = if state.dark_mode {
                        "Light Theme"
                    } else {
                        "Dark Theme"
                    };
                    if subtle_btn(ui, pal, theme_label).clicked() {
                        state.dark_mode = !state.dark_mode;
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(concat!("v", env!("CARGO_PKG_VERSION")))
                                .size(11.0)
                                .color(pal.text_muted),
                        );
                    });
                });

                ui.add_space(10.0);
                render_sidebar_bridge_card(ui, ctx, state, pal, tokio_handle);
            });
        });
}

fn sidebar_nav_item(
    ui: &mut egui::Ui,
    pal: StudioPalette,
    active_tab: &mut StudioTab,
    tab: StudioTab,
    label: &str,
    badge: Option<String>,
) {
    let active = *active_tab == tab;
    let fill = if active { pal.accent_soft } else { Color32::TRANSPARENT };
    let border = if active {
        pal.accent.gamma_multiply(0.45)
    } else {
        Color32::TRANSPARENT
    };
    let text_col = if active { pal.text_primary } else { pal.text_secondary };

    let resp = Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::symmetric(10, 9))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                let (icon_rect, _) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                paint_nav_icon(
                    ui.painter(),
                    icon_rect.center(),
                    tab,
                    if active { pal.accent_fg } else { pal.text_muted },
                );
                ui.label(RichText::new(label).size(13.0).strong().color(text_col));
                if let Some(ref b) = badge {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        Frame::new()
                            .fill(if active { pal.accent } else { pal.surface_alt })
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(Margin::symmetric(6, 1))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new(b)
                                        .size(10.5)
                                        .strong()
                                        .color(if active { Color32::WHITE } else { pal.text_muted }),
                                );
                            });
                    });
                }
            });
        })
        .response
        .interact(Sense::click());

    if resp.clicked() {
        *active_tab = tab;
    }
}

fn render_sidebar_bridge_card(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    state: &mut StudioState,
    pal: StudioPalette,
    tokio_handle: Option<&tokio::runtime::Handle>,
) {
    #[cfg(not(feature = "bridge"))]
    let _ = (ctx, tokio_handle);

    Frame::new()
        .fill(pal.surface)
        .stroke(Stroke::new(1.0, pal.border))
        .corner_radius(CornerRadius::same(11))
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());

            #[cfg(feature = "bridge")]
            {
                let (dot_col, status_txt) = if state.bridge_url.is_some() {
                    (pal.success, "Bridge Live")
                } else if state.bridge_port_conflict.is_some() {
                    (pal.danger, "Port Busy")
                } else {
                    (pal.warning, "Bridge Paused")
                };

                ui.horizontal(|ui| {
                    let (dot_r, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
                    ui.painter().circle_filled(dot_r.center(), 4.2, dot_col);
                    ui.label(
                        RichText::new(status_txt)
                            .size(12.5)
                            .strong()
                            .color(pal.text_primary),
                    );
                });

                if let Some(ref url) = state.bridge_url {
                    ui.add_space(4.0);
                    let short = url.strip_prefix("http://").unwrap_or(url);
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(short)
                                .monospace()
                                .size(11.5)
                                .color(pal.accent_fg),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if subtle_btn(ui, pal, "Copy").clicked() {
                                ctx.copy_text(url.clone());
                                state.banner_notice = Some((
                                    true,
                                    "Copied local bridge address to clipboard.".into(),
                                ));
                            }
                        });
                    });
                    ui.add_space(6.0);
                    let pause = egui::Button::new(
                        RichText::new("Pause Bridge")
                            .size(12.5)
                            .strong()
                            .color(pal.text_primary),
                    )
                    .fill(pal.btn_secondary_bg)
                    .stroke(Stroke::new(1.0, pal.border))
                    .corner_radius(CornerRadius::same(8))
                    .min_size(Vec2::new(ui.available_width(), 32.0));
                    if ui.add(pause).clicked() {
                        state.stop_bridge();
                    }
                } else {
                    ui.add_space(4.0);
                    let msg = if let Some(p) = state.bridge_port_conflict {
                        format!("Port {p} is already bound.")
                    } else {
                        "Local bridge is stopped.".to_owned()
                    };
                    ui.label(RichText::new(msg).size(11.5).color(pal.text_muted));
                    ui.add_space(6.0);
                    if let Some(h) = tokio_handle {
                        let start = egui::Button::new(
                            RichText::new("Start Protection")
                                .size(12.5)
                                .strong()
                                .color(Color32::WHITE),
                        )
                        .fill(pal.accent)
                        .stroke(Stroke::new(1.0, pal.accent_hover))
                        .corner_radius(CornerRadius::same(8))
                        .min_size(Vec2::new(ui.available_width(), 32.0));
                        if ui.add(start).clicked() {
                            state.start_bridge(h);
                        }
                        if state.bridge_port_conflict.is_some() {
                            ui.add_space(4.0);
                            let free_btn = egui::Button::new(
                                RichText::new("Use Free Port")
                                    .size(12.0)
                                    .strong()
                                    .color(pal.text_primary),
                            )
                            .fill(pal.btn_secondary_bg)
                            .stroke(Stroke::new(1.0, pal.border))
                            .corner_radius(CornerRadius::same(8))
                            .min_size(Vec2::new(ui.available_width(), 30.0));
                            if ui.add(free_btn).clicked() {
                                state.start_bridge_on_free_port(h);
                            }
                        }
                    }
                }
            }
        });
}

fn render_compact_top_nav(
    ctx: &egui::Context,
    state: &mut StudioState,
    pal: StudioPalette,
    tokio_handle: Option<&tokio::runtime::Handle>,
) {
    #[cfg(not(feature = "bridge"))]
    let _ = tokio_handle;

    egui::TopBottomPanel::top("studio_compact_nav")
        .frame(
            Frame::new()
                .fill(pal.sidebar_bg)
                .stroke(Stroke::new(1.0, pal.border))
                .inner_margin(Margin::symmetric(16, 10)),
        )
        .show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                paint_wingwalk_mark(ui, pal, 26.0);
                ui.label(
                    RichText::new("Wingwalk")
                        .size(15.0)
                        .strong()
                        .color(pal.text_primary),
                );
                ui.add_space(6.0);

                for (tab, title) in [
                    (StudioTab::Setup, "Setup"),
                    (StudioTab::QuickFix, "Quick Fix"),
                    (StudioTab::Safety, "Security"),
                ] {
                    let active = state.active_tab == tab;
                    let btn = egui::Button::new(
                        RichText::new(title)
                            .size(12.0)
                            .strong()
                            .color(if active { Color32::WHITE } else { pal.text_secondary }),
                    )
                    .fill(if active { pal.accent } else { pal.surface })
                    .stroke(Stroke::new(1.0, if active { pal.accent } else { pal.border }))
                    .corner_radius(CornerRadius::same(8));
                    if ui.add(btn).clicked() {
                        state.active_tab = tab;
                    }
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let t_lbl = if state.dark_mode { "Light" } else { "Dark" };
                    if subtle_btn(ui, pal, t_lbl).clicked() {
                        state.dark_mode = !state.dark_mode;
                    }
                    #[cfg(feature = "bridge")]
                    {
                        if state.bridge_url.is_some() {
                            if subtle_btn(ui, pal, "Pause").clicked() {
                                state.stop_bridge();
                            }
                            status_pill(ui, "Live", pal.success_fg, pal.success_soft, pal.success);
                        } else if let Some(h) = tokio_handle {
                            if primary_btn(ui, pal, "Start").clicked() {
                                state.start_bridge(h);
                            }
                        } else {
                            status_pill(ui, "Paused", pal.warning_fg, pal.warning_soft, pal.warning);
                        }
                    }
                });
            });
        });
}

fn render_page_header(ui: &mut egui::Ui, state: &StudioState, pal: StudioPalette) {
    let (title, subtitle) = match state.active_tab {
        StudioTab::Setup => (
            "Overview & Guided Setup",
            "Connect your local workspace, hardware security key, and browser extension.",
        ),
        StudioTab::QuickFix => (
            "Quick Fix & AI Council",
            "Describe a bug, capture a screen region, or record a causal trace for automated repair.",
        ),
        StudioTab::Safety => (
            "Security, Signing & Bridge",
            "Audit YubiKey Git commit signing and tune workspace isolation & bridge ports.",
        ),
    };
    let (done_steps, total_steps) = state.setup_progress();

    ui.horizontal_wrapped(|ui| {
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 3.0;
            ui.label(
                RichText::new(title)
                    .size(22.0)
                    .strong()
                    .color(pal.text_primary),
            );
            ui.label(
                RichText::new(subtitle)
                    .size(13.0)
                    .color(pal.text_muted),
            );
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let (pill_txt, fg, bg, border) = if done_steps == total_steps {
                (
                    format!("Ready ({done_steps}/{total_steps})"),
                    pal.success_fg,
                    pal.success_soft,
                    pal.success.gamma_multiply(0.55),
                )
            } else {
                (
                    format!("Setup {done_steps}/{total_steps}"),
                    pal.warning_fg,
                    pal.warning_soft,
                    pal.warning.gamma_multiply(0.55),
                )
            };
            status_pill(ui, &pill_txt, fg, bg, border);
        });
    });
}

fn render_banner_notice(
    ui: &mut egui::Ui,
    state: &mut StudioState,
    pal: StudioPalette,
    tokio_handle: Option<&tokio::runtime::Handle>,
) {
    #[cfg(not(feature = "bridge"))]
    let _ = tokio_handle;

    let Some((ok, msg)) = state.banner_notice.clone() else {
        return;
    };
    ui.add_space(10.0);

    let (accent_col, bg, fg) = if ok {
        (pal.success, pal.success_soft, pal.success_fg)
    } else {
        (pal.danger, pal.danger_soft, pal.danger_fg)
    };

    let mut dismiss = false;
    Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, accent_col.gamma_multiply(0.6)))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(14, 10))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                let (bar_r, _) = ui.allocate_exact_size(Vec2::new(4.0, 22.0), Sense::hover());
                ui.painter()
                    .rect_filled(bar_r, CornerRadius::same(2), accent_col);
                ui.label(RichText::new(&msg).size(12.5).strong().color(fg));

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if subtle_btn(ui, pal, "Dismiss").clicked() {
                        dismiss = true;
                    }
                    #[cfg(feature = "bridge")]
                    if !ok
                        && state.bridge_port_conflict.is_some()
                        && let Some(h) = tokio_handle
                    {
                        if subtle_btn(ui, pal, "Retry").clicked() {
                            state.start_bridge(h);
                        }
                        if primary_btn(ui, pal, "Start on Free Port").clicked() {
                            state.start_bridge_on_free_port(h);
                        }
                    }
                });
            });
        });

    if dismiss {
        state.banner_notice = None;
    }
}

// ---------------------------------------------------------------------------
// Tab 1: Overview & Guided Setup
// ---------------------------------------------------------------------------

fn render_setup_tab(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    state: &mut StudioState,
    pal: StudioPalette,
    compact: bool,
) {
    let step1_done = Path::new(state.project_dir_draft.trim()).is_dir();
    let step2_done =
        state.config.webauthn.mode == WebAuthnMode::Off || !state.enrolled_keys.is_empty();
    let step3_done = !state.config.bridge.extension_ids.is_empty();
    #[cfg(feature = "bridge")]
    let step4_done = state.bridge_handle.is_some();
    #[cfg(not(feature = "bridge"))]
    let step4_done = true;

    // Compact readiness progress card
    full_width_card(ui, pal, None, |ui| {
        let done_count = usize::from(step1_done)
            + usize::from(step2_done)
            + usize::from(step3_done)
            + usize::from(step4_done);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Workspace Readiness")
                    .size(13.5)
                    .strong()
                    .color(pal.text_primary),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(
                    RichText::new(format!("{done_count} of 4 milestones active"))
                        .size(12.0)
                        .color(pal.text_muted),
                );
            });
        });
        ui.add_space(8.0);
        let (bar_rect, _) =
            ui.allocate_exact_size(Vec2::new(ui.available_width(), 6.0), Sense::hover());
        ui.painter()
            .rect_filled(bar_rect, CornerRadius::same(3), pal.surface_alt);
        let frac = (done_count as f32 / 4.0).clamp(0.06, 1.0);
        let fill_rect = Rect::from_min_size(
            bar_rect.min,
            Vec2::new(bar_rect.width() * frac, bar_rect.height()),
        );
        ui.painter().rect_filled(
            fill_rect,
            CornerRadius::same(3),
            if done_count == 4 { pal.success } else { pal.accent },
        );
        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            for (label, ok) in [
                ("1. Project", step1_done),
                ("2. YubiKey", step2_done),
                ("3. Chrome", step3_done),
                ("4. Bridge", step4_done),
            ] {
                let (fg, bg, border) = if ok {
                    (pal.success_fg, pal.success_soft, pal.success.gamma_multiply(0.5))
                } else {
                    (pal.text_muted, pal.surface_alt, pal.border)
                };
                let txt = if ok {
                    format!("✓ {label}")
                } else {
                    format!("○ {label}")
                };
                status_pill(ui, &txt, fg, bg, border);
            }
        });
    });

    ui.add_space(12.0);

    // Step 1: Project & Website
    let card1_border = step1_done.then(|| pal.success.gamma_multiply(0.45));
    full_width_card(ui, pal, card1_border, |ui| {
        card_header(
            ui,
            pal,
            if step1_done { "1 · Ready" } else { "Step 1" },
            "Project & Website Target",
            step1_done,
            false,
        );
        ui.add_space(6.0);
        ui.label(
            RichText::new(
                "Choose the local repository folder Wingwalk patches and the website URL you inspect.",
            )
            .size(12.5)
            .color(pal.text_secondary),
        );
        ui.add_space(12.0);

        ui.label(
            RichText::new("Project Folder")
                .size(12.0)
                .strong()
                .color(pal.text_secondary),
        );
        ui.add_space(4.0);
        let row_w = ui.available_width();
        let browse_w = if cfg!(target_os = "macos") { 96.0 } else { 0.0 };
        let input_w = (row_w - browse_w - if browse_w > 0.0 { 10.0 } else { 0.0 }).max(180.0);
        ui.horizontal(|ui| {
            styled_singleline(
                ui,
                pal,
                &mut state.project_dir_draft,
                "/path/to/your/project",
                input_w,
            );
            #[cfg(target_os = "macos")]
            {
                let pick_lbl = if state.pending_folder_pick.is_some() {
                    "Picking…"
                } else {
                    "Browse…"
                };
                if secondary_btn(ui, pal, pick_lbl).clicked() {
                    state.spawn_folder_picker();
                }
            }
        });

        ui.add_space(10.0);
        ui.label(
            RichText::new("Website URL")
                .size(12.0)
                .strong()
                .color(pal.text_secondary),
        );
        ui.add_space(4.0);
        styled_singleline(
            ui,
            pal,
            &mut state.website_url_draft,
            "https://your-website.com",
            ui.available_width(),
        );

        ui.add_space(10.0);
        let helpers: Vec<String> = state
            .detected_seats
            .iter()
            .filter(|s| s.enabled)
            .map(|s| format!("{} ({:?})", s.id, s.adapter))
            .collect();
        ui.horizontal_wrapped(|ui| {
            status_pill(
                ui,
                &format!("Stack: {}", stack_label(state.detected_stack)),
                pal.accent_fg,
                pal.accent_soft,
                pal.accent.gamma_multiply(0.45),
            );
            let ai_txt = if helpers.is_empty() {
                "AI Council: Simulated Demo".to_owned()
            } else {
                format!("AI Council: {}", helpers.join(" · "))
            };
            status_pill(ui, &ai_txt, pal.text_secondary, pal.surface_alt, pal.border);
        });

        ui.add_space(12.0);
        if primary_btn(ui, pal, "Save Project & Website").clicked()
            && let Err(e) = state.save_config()
        {
            state.banner_notice = Some((false, format!("Save failed: {e}")));
        }
    });

    ui.add_space(12.0);

    // Step 2: Physical Security Key (YubiKey)
    let card2_border = step2_done.then(|| pal.success.gamma_multiply(0.45));
    full_width_card(ui, pal, card2_border, |ui| {
        card_header(
            ui,
            pal,
            if step2_done { "2 · Ready" } else { "Step 2" },
            "Physical Security Key (YubiKey)",
            step2_done,
            false,
        );
        ui.add_space(6.0);
        ui.label(
            RichText::new(
                "Require a physical hardware key tap before AI patches or live website deploys can execute.",
            )
            .size(12.5)
            .color(pal.text_secondary),
        );
        ui.add_space(10.0);

        let mut mode_changed = false;
        let modes = [
            (
                WebAuthnMode::Strict,
                "Maximum Safety",
                "Tap YubiKey to unlock, apply, and publish.",
            ),
            (
                WebAuthnMode::GatesOnly,
                "Touch Before Changes",
                "Require tap on patch apply and live deploy.",
            ),
            (
                WebAuthnMode::Off,
                "Standard (No Key)",
                "Local bearer token only without hardware key.",
            ),
        ];

        if compact {
            for (mode, title, desc) in modes {
                let selected = state.config.webauthn.mode == mode;
                if option_card(ui, pal, selected, title, desc, ui.available_width()) && !selected {
                    state.config.webauthn.mode = mode;
                    mode_changed = true;
                }
                ui.add_space(6.0);
            }
        } else {
            let col_w = ((ui.available_width() - 20.0) / 3.0).max(160.0);
            ui.columns(3, |cols| {
                for (idx, (mode, title, desc)) in modes.into_iter().enumerate() {
                    let selected = state.config.webauthn.mode == mode;
                    if option_card(&mut cols[idx], pal, selected, title, desc, col_w - 24.0)
                        && !selected
                    {
                        state.config.webauthn.mode = mode;
                        mode_changed = true;
                    }
                }
            });
        }
        if mode_changed {
            let _ = state.save_config();
        }

        ui.add_space(10.0);
        if state.enrolled_keys.is_empty() {
            Frame::new()
                .fill(pal.warning_soft)
                .stroke(Stroke::new(1.0, pal.warning.gamma_multiply(0.5)))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        RichText::new(
                            "No security keys enrolled yet. Plug in your YubiKey, enter a label, and enroll in Chrome.",
                        )
                        .size(12.0)
                        .color(pal.warning_fg),
                    );
                });
        } else {
            let mut remove_id: Option<String> = None;
            for k in &state.enrolled_keys {
                Frame::new()
                    .fill(pal.surface_alt)
                    .stroke(Stroke::new(1.0, pal.border))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(12, 8))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            let (dot, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
                            ui.painter().circle_filled(dot.center(), 4.0, pal.success);
                            ui.label(
                                RichText::new(&k.label)
                                    .size(13.0)
                                    .strong()
                                    .color(pal.text_primary),
                            );
                            let short_id = if k.id.len() > 14 {
                                format!("{}…", &k.id[..14])
                            } else {
                                k.id.clone()
                            };
                            ui.label(
                                RichText::new(short_id)
                                    .monospace()
                                    .size(11.5)
                                    .color(pal.text_muted),
                            );
                            status_pill(
                                ui,
                                &format!("{}× signed", k.sign_count),
                                pal.success_fg,
                                pal.success_soft,
                                pal.success.gamma_multiply(0.4),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if subtle_btn(ui, pal, "Remove").clicked() {
                                    remove_id = Some(k.id.clone());
                                }
                            });
                        });
                    });
                ui.add_space(4.0);
            }
            if let Some(id) = remove_id {
                #[cfg(feature = "webauthn")]
                if let Ok(mgr) =
                    crate::webauthn::WebAuthnManager::new(state.config.to_webauthn_policy())
                {
                    let _ = mgr.revoke_key(&id);
                    state.refresh_keys();
                }
            }
        }

        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            styled_singleline(
                ui,
                pal,
                &mut state.key_label_draft,
                "YubiKey label",
                190.0,
            );
            #[cfg(feature = "bridge")]
            if primary_btn(ui, pal, "Add Security Key in Browser").clicked() {
                if let Some(ref handle) = state.bridge_handle {
                    let nonce = handle.webauthn().arm_cli_enrollment(&state.key_label_draft);
                    let url = format!(
                        "{}/auth?mode=enroll&enroll={nonce}",
                        handle.localhost_url()
                    );
                    match open_with_os(&url) {
                        Ok(()) => {
                            state.banner_notice = Some((
                                true,
                                "Opened browser security-key enrollment — tap your YubiKey, then click Refresh Keys.".into(),
                            ));
                        }
                        Err(e) => {
                            ctx.copy_text(url);
                            state.banner_notice = Some((
                                false,
                                format!("Could not auto-open browser ({e}); enrollment link copied to clipboard."),
                            ));
                        }
                    }
                } else {
                    state.banner_notice = Some((
                        false,
                        "Start the local bridge in the sidebar first before enrolling a Security Key.".into(),
                    ));
                }
            }
            if secondary_btn(ui, pal, "Refresh Keys").clicked() {
                state.refresh_keys();
            }
        });
    });

    ui.add_space(12.0);

    // Step 3: Chrome Browser Extension
    let card3_border = step3_done.then(|| pal.success.gamma_multiply(0.45));
    full_width_card(ui, pal, card3_border, |ui| {
        card_header(
            ui,
            pal,
            if step3_done { "3 · Ready" } else { "Step 3" },
            "Connect Chrome Browser Extension",
            step3_done,
            false,
        );
        ui.add_space(6.0);
        ui.label(
            RichText::new(
                "1. Open chrome://extensions → enable Developer mode → Load unpacked → select the Wingwalk extension folder.\n\
                 2. Click the Wingwalk icon in Chrome, copy its 32-letter Extension ID, and connect it below.",
            )
            .size(12.5)
            .color(pal.text_secondary),
        );
        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            if let Some(ref ext_dir) = state.extension_dir
                && secondary_btn(ui, pal, "Open Extension Folder").clicked()
            {
                let _ = open_with_os(&ext_dir.to_string_lossy());
            }
            #[cfg(feature = "bridge")]
            if let Some(ref url) = state.bridge_url
                && secondary_btn(ui, pal, "Copy Connection Address").clicked()
            {
                ctx.copy_text(url.clone());
                state.banner_notice = Some((
                    true,
                    "Copied Connection Address for the Chrome extension popup.".into(),
                ));
            }
        });
        ui.add_space(10.0);
        let row_w = ui.available_width();
        let input_w = (row_w - 165.0).max(180.0);
        ui.horizontal_wrapped(|ui| {
            styled_singleline(
                ui,
                pal,
                &mut state.extension_id_draft,
                "32 lowercase letters from extension popup",
                input_w,
            );
            if primary_btn(ui, pal, "Connect Extension").clicked() {
                let raw = state.extension_id_draft.trim().to_ascii_lowercase();
                if raw.len() != 32 || !raw.bytes().all(|b| b.is_ascii_lowercase()) {
                    state.banner_notice = Some((
                        false,
                        "Extension ID must be the 32-letter code shown in the Chrome popup.".into(),
                    ));
                } else {
                    if !state.config.bridge.extension_ids.contains(&raw) {
                        state.config.bridge.extension_ids.push(raw.clone());
                    }
                    #[cfg(feature = "bridge")]
                    if let Some(ref handle) = state.bridge_handle {
                        let _ = handle.pin_extension_id(&raw);
                    }
                    let _ = state.save_config();
                    state.extension_id_draft.clear();
                }
            }
        });
        if !state.config.bridge.extension_ids.is_empty() {
            ui.add_space(8.0);
            let mut remove_ext: Option<String> = None;
            ui.horizontal_wrapped(|ui| {
                for ext_id in &state.config.bridge.extension_ids {
                    Frame::new()
                        .fill(pal.success_soft)
                        .stroke(Stroke::new(1.0, pal.success.gamma_multiply(0.5)))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::symmetric(10, 4))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(ext_id)
                                        .monospace()
                                        .size(11.5)
                                        .color(pal.success_fg),
                                );
                                if ui
                                    .add(
                                        egui::Button::new(
                                            RichText::new("×").size(12.0).color(pal.success_fg),
                                        )
                                        .frame(false),
                                    )
                                    .clicked()
                                {
                                    remove_ext = Some(ext_id.clone());
                                }
                            });
                        });
                }
            });
            if let Some(id) = remove_ext {
                state.config.bridge.extension_ids.retain(|e| e != &id);
                let _ = state.save_config();
            }
        }
    });

    ui.add_space(12.0);

    // Step 4: Try It Now
    full_width_card(ui, pal, None, |ui| {
        card_header(ui, pal, "Step 4", "Capture & Self-Repair Now", true, true);
        ui.add_space(6.0);
        ui.label(
            RichText::new(
                "Draw a box around any visual bug on your desktop or open the Quick Fix workbench.",
            )
            .size(12.5)
            .color(pal.text_secondary),
        );
        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            if primary_btn(ui, pal, "Capture Screen Area & Fix").clicked() {
                trigger_desktop_capture(state);
            }
            if secondary_btn(ui, pal, "Open Quick Fix Panel").clicked() {
                state.active_tab = StudioTab::QuickFix;
                state.ui_state.bubble_open = true;
            }
        });
    });
}

fn trigger_desktop_capture(state: &mut StudioState) {
    match unique_private_capture_path("studio", "png")
        .and_then(|out| capture_os_interactive(&out).map(|()| out))
    {
        Ok(out) => {
            let (w, h) = image::image_dimensions(&out).unwrap_or((800, 600));
            let att = VisualAttachment {
                crop_png_path: out.clone(),
                annotated_full_png_path: out,
                crop_width_px: w,
                crop_height_px: h,
                full_width_px: w,
                full_height_px: h,
                region_summary: format!("Desktop capture ({w}x{h} px)"),
            };
            let subj = CalloutSubject::visual_region(
                format!("studio:capture:{}", crate::repair::now_ms()),
                "Selected Screen Area",
                "User selected a region from Wingwalk Control Center.",
                att,
            );
            state.ui_state.open_subject(subj, None);
            state.ui_state.awaiting_user_description = true;
            state.ui_state.bubble_open = true;
            state.active_tab = StudioTab::QuickFix;
        }
        Err(e) => {
            state.banner_notice = Some((false, format!("Screen capture canceled: {e}")));
        }
    }
}

// ---------------------------------------------------------------------------
// Tab 2: Quick Fix & AI Council
// ---------------------------------------------------------------------------

fn render_quick_fix_tab(ui: &mut egui::Ui, state: &mut StudioState, pal: StudioPalette) {
    full_width_card(ui, pal, None, |ui| {
        card_header(
            ui,
            pal,
            "Workbench",
            "Ask AI Council or Capture a Screen Bug",
            true,
            true,
        );
        ui.add_space(10.0);

        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("Deliberation Depth:")
                    .size(12.5)
                    .strong()
                    .color(pal.text_secondary),
            );
            for (mode, label) in [
                (DeliberationMode::Parallel, "Fast"),
                (DeliberationMode::Collaborate, "Team Review"),
                (DeliberationMode::Murderboard, "Deep Check"),
            ] {
                let selected = state.ui_state.deliberation_mode == mode;
                let btn = egui::Button::new(
                    RichText::new(label)
                        .size(12.0)
                        .strong()
                        .color(if selected { Color32::WHITE } else { pal.text_secondary }),
                )
                .fill(if selected { pal.accent } else { pal.surface_alt })
                .stroke(Stroke::new(1.0, if selected { pal.accent } else { pal.border }))
                .corner_radius(CornerRadius::same(8))
                .min_size(Vec2::new(0.0, 28.0));
                if ui.add(btn).clicked() {
                    state.ui_state.deliberation_mode = mode;
                }
            }
        });

        let mode_desc = match state.ui_state.deliberation_mode {
            DeliberationMode::Parallel => {
                "Parallel seats analyze independently and synthesize one concise fix."
            }
            DeliberationMode::Collaborate => {
                "Multi-round peer review across seats before proposing a patch."
            }
            DeliberationMode::Murderboard => {
                "Adversarial murderboard audit that challenges assumptions and edge cases."
            }
        };
        ui.add_space(4.0);
        ui.label(RichText::new(mode_desc).size(12.0).color(pal.text_muted));

        ui.add_space(10.0);
        Frame::new()
            .fill(pal.input_bg)
            .stroke(Stroke::new(1.0, pal.border_strong))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::same(10))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.add(
                    egui::TextEdit::multiline(&mut state.quick_prompt_draft)
                        .frame(false)
                        .desired_rows(3)
                        .desired_width(ui.available_width())
                        .text_color(pal.text_primary)
                        .hint_text(
                            RichText::new("Describe what looks broken or what you'd like changed…")
                                .color(pal.text_muted),
                        ),
                );
            });

        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            if primary_btn(ui, pal, "Ask AI Council").clicked() {
                let text = state.quick_prompt_draft.trim().to_owned();
                if !text.is_empty() {
                    let subj = CalloutSubject::alert(
                        format!("studio:prompt:{}", crate::repair::now_ms()),
                        "Quick Fix Request",
                        "User Request",
                        "",
                        &text,
                    );
                    state.ui_state.open_subject(subj, None);
                    state.ui_state.bubble_open = true;
                    if let Some(active) = state.ui_state.active_subject.clone() {
                        state.runtime.request_explain_with_options(
                            active,
                            state.ui_state.routing.clone(),
                            state.ui_state.deliberation_mode,
                            state.ui_state.selected_seat_ids.clone(),
                            None,
                            Some(text),
                            json!({ "workspace": state.config.wingwalk.workspace }),
                            false,
                        );
                    }
                    state.quick_prompt_draft.clear();
                } else {
                    state.banner_notice = Some((
                        false,
                        "Enter a description first or use Capture Screen Area.".into(),
                    ));
                }
            }
            if secondary_btn(ui, pal, "Capture Screen Area").clicked() {
                trigger_desktop_capture(state);
            }
            let _ = watch_me_button(ui, &mut state.ui_state, &state.runtime, true);
            let _ = voice_mic_button(ui, &mut state.ui_state);
            if subtle_btn(ui, pal, "Toggle Callout Drawer").clicked() {
                state.ui_state.bubble_open = !state.ui_state.bubble_open;
            }
        });
    });

    ui.add_space(12.0);

    // Live Workspace & Active Tasks Card
    let tasks = state.runtime.background_tasks();
    full_width_card(ui, pal, None, |ui| {
        card_header(
            ui,
            pal,
            &format!("{} Tasks", tasks.len()),
            "Active Workspace & Background Council Jobs",
            !tasks.is_empty(),
            true,
        );
        ui.add_space(8.0);
        ui.label(
            RichText::new(format!(
                "Workspace: {}",
                state.config.wingwalk.workspace.display()
            ))
            .monospace()
            .size(12.0)
            .color(pal.text_secondary),
        );
        ui.add_space(6.0);
        if tasks.is_empty() {
            ui.label(
                RichText::new(
                    "No background repair or diagnosis jobs running. Submit a prompt or capture a screen area above.",
                )
                .size(12.5)
                .color(pal.text_muted),
            );
        } else {
            for t in &tasks {
                Frame::new()
                    .fill(pal.surface_alt)
                    .stroke(Stroke::new(1.0, pal.border))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(12, 8))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            let (txt, fg, bg, bdr) = if t.is_running {
                                ("Running", pal.accent_fg, pal.accent_soft, pal.accent)
                            } else if t.is_error {
                                ("Error", pal.danger_fg, pal.danger_soft, pal.danger)
                            } else {
                                ("Ready", pal.success_fg, pal.success_soft, pal.success)
                            };
                            status_pill(ui, txt, fg, bg, bdr);
                            ui.label(
                                RichText::new(&t.label)
                                    .size(12.5)
                                    .strong()
                                    .color(pal.text_primary),
                            );
                        });
                    });
                ui.add_space(4.0);
            }
        }
    });
}

// ---------------------------------------------------------------------------
// Tab 3: Security, Signing & Bridge
// ---------------------------------------------------------------------------

fn render_safety_tab(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    state: &mut StudioState,
    pal: StudioPalette,
) {
    let git_border = state
        .git_audit
        .head_signed_ok
        .then(|| pal.success.gamma_multiply(0.45));
    full_width_card(ui, pal, git_border, |ui| {
        card_header(
            ui,
            pal,
            if state.git_audit.head_signed_ok {
                "Verified"
            } else {
                "Git Audit"
            },
            "GitHub Hardware Commit Signing",
            state.git_audit.head_signed_ok,
            !state.git_audit.checked,
        );
        ui.add_space(6.0);
        ui.label(
            RichText::new(
                "GitHub rejects unsigned pushes to main when 'Require signed commits' is enabled, even if untrusted software runs locally.",
            )
            .size(12.5)
            .color(pal.text_secondary),
        );
        ui.add_space(10.0);

        ui.horizontal_wrapped(|ui| {
            if primary_btn(ui, pal, "Check Git Signing Status").clicked() {
                state.refresh_git_audit();
            }
            let ws_str = state.config.wingwalk.workspace.display();
            let setup_cmds = format!(
                "/opt/homebrew/bin/ssh-keygen -t ed25519-sk -O resident -O verify-required -f ~/.ssh/id_ed25519_sk\n\
                 git -C {ws_str} config gpg.format ssh\n\
                 git -C {ws_str} config gpg.ssh.program /opt/homebrew/bin/ssh-keygen\n\
                 git -C {ws_str} config user.signingkey ~/.ssh/id_ed25519_sk.pub\n\
                 git -C {ws_str} config commit.gpgsign true"
            );
            if secondary_btn(ui, pal, "Copy YubiKey Git Signing Commands").clicked() {
                ctx.copy_text(setup_cmds);
                state.banner_notice = Some((true, "Copied Git YubiKey signing commands.".into()));
            }
        });

        if state.git_audit.checked {
            ui.add_space(10.0);
            for (ok, label) in [
                (state.git_audit.gpg_format_ssh, "SSH commit signing format (`gpg.format = ssh`)"),
                (state.git_audit.gpgsign_enabled, "Auto-sign commits enabled (`commit.gpgsign = true`)"),
                (
                    state.git_audit.fido2_program_ok,
                    "Homebrew OpenSSH FIDO2 keygen configured",
                ),
                (state.git_audit.head_signed_ok, "Latest commit (HEAD) signature verified"),
            ] {
                Frame::new()
                    .fill(pal.surface_alt)
                    .stroke(Stroke::new(1.0, pal.border))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(12, 7))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            let (badge, fg, bg, bdr) = if ok {
                                ("PASS", pal.success_fg, pal.success_soft, pal.success.gamma_multiply(0.5))
                            } else {
                                ("NEEDS SETUP", pal.warning_fg, pal.warning_soft, pal.warning.gamma_multiply(0.5))
                            };
                            status_pill(ui, badge, fg, bg, bdr);
                            ui.label(RichText::new(label).size(12.5).color(pal.text_primary));
                        });
                    });
                ui.add_space(4.0);
            }
            ui.add_space(4.0);
            ui.label(
                RichText::new(&state.git_audit.summary)
                    .size(12.0)
                    .color(pal.text_muted),
            );
        }
    });

    ui.add_space(12.0);

    // Guardrails, Bridge Port & Config Location Card
    full_width_card(ui, pal, None, |ui| {
        card_header(
            ui,
            pal,
            "Policy",
            "Guardrails, Bridge Port & Config",
            true,
            true,
        );
        ui.add_space(8.0);

        let mut changed = false;
        changed |= guardrail_row(
            ui,
            pal,
            &mut state.config.bridge.allow_mutations,
            "Allow approved AI patches & deploys",
            "Enables applying staged diffs and running configured deploy commands after approval.",
        );
        ui.add_space(6.0);
        changed |= guardrail_row(
            ui,
            pal,
            &mut state.config.repair.require_signed_head,
            "Require YubiKey-signed HEAD before deploy",
            "Blocks Gate-2 live deploy unless the latest Git commit passes hardware signature verification.",
        );
        ui.add_space(6.0);
        changed |= guardrail_row(
            ui,
            pal,
            &mut state.config.repair.isolated_worktree,
            "Stage edits inside an isolated Git worktree",
            "Tests and reviews AI patches in a temporary worktree before touching your working tree.",
        );
        if changed {
            let _ = state.save_config();
        }

        ui.add_space(12.0);
        ui.label(
            RichText::new("Local Bridge Port (0 = automatic free port)")
                .size(12.0)
                .strong()
                .color(pal.text_secondary),
        );
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            styled_singleline(ui, pal, &mut state.bridge_port_draft, "0", 120.0);
            if primary_btn(ui, pal, "Save Bridge Settings").clicked()
                && let Err(e) = state.save_config()
            {
                state.banner_notice = Some((false, format!("Save failed: {e}")));
            }
        });

        ui.add_space(12.0);
        Frame::new()
            .fill(pal.surface_alt)
            .stroke(Stroke::new(1.0, pal.border))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "Config (0600): {}",
                            state.config_path.display()
                        ))
                        .monospace()
                        .size(11.5)
                        .color(pal.text_secondary),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if subtle_btn(ui, pal, "Reveal in Finder").clicked() {
                            let _ = reveal_in_finder(&state.config_path);
                        }
                    });
                });
            });
    });
}

fn guardrail_row(
    ui: &mut egui::Ui,
    pal: StudioPalette,
    value: &mut bool,
    title: &str,
    subtitle: &str,
) -> bool {
    let mut changed = false;
    Frame::new()
        .fill(pal.surface_alt)
        .stroke(Stroke::new(1.0, pal.border))
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::symmetric(12, 9))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                changed = ui.checkbox(value, "").changed();
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    ui.label(
                        RichText::new(title)
                            .size(13.0)
                            .strong()
                            .color(pal.text_primary),
                    );
                    ui.label(
                        RichText::new(subtitle)
                            .size(11.5)
                            .color(pal.text_muted),
                    );
                });
            });
        });
    changed
}

// ---------------------------------------------------------------------------
// Native App Runner
// ---------------------------------------------------------------------------

struct StudioApp {
    state: StudioState,
    tokio_handle: tokio::runtime::Handle,
}

impl eframe::App for StudioApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        render_studio_ui(ctx, &mut self.state, Some(&self.tokio_handle));
    }
}

/// Launches the Wingwalk Desktop Control Center window on the main thread, starting
/// the local bridge on `tokio_handle` automatically.
pub fn run_studio(
    config: WingwalkConfig,
    config_path: Option<PathBuf>,
    force_sim: bool,
    tokio_handle: tokio::runtime::Handle,
) -> Result<()> {
    let mut state = StudioState::new(config, config_path, force_sim)?;
    #[cfg(feature = "bridge")]
    state.start_bridge(&tokio_handle);

    let initial_dark = state.dark_mode;
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1040.0, 740.0])
            .with_min_inner_size([640.0, 520.0])
            .with_icon(Arc::new(build_window_icon())),
        ..Default::default()
    };

    eframe::run_native(
        "Wingwalk Control Center",
        options,
        Box::new(move |cc| {
            apply_studio_theme(&cc.egui_ctx, initial_dark);
            Ok(Box::new(StudioApp {
                state,
                tokio_handle,
            }))
        }),
    )
    .map_err(|e| Error::Config(format!("failed to launch Wingwalk Control Center: {e}")))
}
