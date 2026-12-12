#![forbid(unsafe_code)]

use crate::error::{CouncilError, Result};
use crate::parser::classify_cli_failure;
use crate::router::{
    AuthRequirement, CliAdapter, SeatSpec, adapter_capabilities, clamp_effort_for_capabilities,
    find_executable, is_disallowed_custom_binary, is_disallowed_custom_binary_path,
    is_executable_file,
};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use wingwalk_core::now_ms;
use wingwalk_protocol::{SeatProgressEntry, SeatRunState, sanitize_model_override};
use wingwalk_sandbox::{
    AdapterSandboxExtra, EgressCredentialProxy, EgressProxyConfig, EphemeralSandbox, OsSandboxMode,
    SandboxContext, StreamingWatchdog, confined_ai_command, run_command_streaming, sanitize_text,
};

/// Object-safe boxed future alias.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Callback for live per-seat progress telemetry.
pub type SeatProgressCallback = Arc<dyn Fn(SeatProgressEntry) + Send + Sync>;

/// Low-level invocation request executed by any [`ModelBackend`] (live CLI or mock).
pub struct ModelInvokeRequest<'a> {
    pub seat: &'a SeatSpec,
    pub office: &'a str,
    pub round: u8,
    pub prompt: &'a str,
    pub staged_images: &'a [PathBuf],
    pub staged_session_json: Option<&'a Path>,
    pub sandbox: &'a EphemeralSandbox,
    pub workspace_root: Option<&'a Path>,
    pub read_only: bool,
    pub timeout: Duration,
    pub idle_warn: Duration,
    pub heartbeat_interval: Duration,
    pub cancel_rx: watch::Receiver<bool>,
    pub extra_wait_secs: Arc<AtomicU64>,
    pub on_progress: Option<SeatProgressCallback>,
}

/// Raw structured output returned by a [`ModelBackend`] prior to shared JSON schema validation.
#[derive(Clone, Debug)]
pub struct ModelInvokeResponse {
    pub raw_stdout: String,
    pub raw_stderr: String,
    pub elapsed_ms: u64,
    pub resolved_model: Option<String>,
}

/// Pluggable low-level model execution backend shared by live CLIs and [`MockModelBackend`].
pub trait ModelBackend: Send + Sync {
    /// Lists enabled/available seats configured on this backend.
    fn available_seats(&self) -> Vec<SeatSpec>;

    /// Executes one confined prompt invocation against `req.seat`.
    fn invoke<'a>(
        &'a self,
        req: ModelInvokeRequest<'a>,
    ) -> BoxFuture<'a, Result<ModelInvokeResponse>>;
}

/// Discovered local CLI executables (strictly checked for executable bits; zero hardcoded app paths).
#[derive(Clone, Debug, Default)]
pub struct CliDiscovery {
    pub bins: BTreeMap<String, PathBuf>,
}

impl CliDiscovery {
    /// Scans standard directories and `PATH` for executable AI CLI binaries.
    #[must_use]
    pub fn detect(real_home: Option<&Path>) -> Self {
        let mut bins = BTreeMap::new();
        for name in [
            "claude",
            "codex",
            "gemini",
            "agy-guard",
            "muse",
            "zcode",
            "grok",
            "opencode",
        ] {
            if let Some(p) = find_executable(name, real_home) {
                bins.insert(name.to_owned(), p);
            }
        }
        Self { bins }
    }

    #[must_use]
    pub fn binary_for(&self, adapter: &CliAdapter) -> Option<&Path> {
        match adapter {
            CliAdapter::Custom(_) => None,
            CliAdapter::Agy => self
                .bins
                .get("agy-guard")
                .filter(|path| {
                    path.file_name().is_some_and(|name| name == "agy-guard")
                        && std::fs::canonicalize(path)
                            .is_ok_and(|p| p.file_name().is_some_and(|n| n != "agy"))
                })
                .map(PathBuf::as_path),
            other => self.bins.get(other.label()).map(PathBuf::as_path),
        }
    }
}

/// Builds **stdin-first** CLI arguments and stdin bytes for `adapter`, clamping `--effort` to
/// supported values and enforcing read-only flags where the CLI supports them.
///
/// Invariant: prompts are ALWAYS delivered via stdin (never stuffed into large `argv` arrays!).
#[must_use]
pub fn build_cli_args_stdin_first(
    adapter: &CliAdapter,
    model: Option<&str>,
    effort: Option<&str>,
    prompt: &str,
    staged_images: &[PathBuf],
    workspace_root: Option<&Path>,
    read_only: bool,
) -> (Vec<OsString>, Vec<u8>) {
    let caps = adapter_capabilities(adapter);
    let clean_model = model.and_then(sanitize_model_override);
    let model = clean_model.as_deref();
    let clamped_effort = clamp_effort_for_capabilities(effort, &caps);
    let image_dirs: BTreeSet<PathBuf> = staged_images
        .iter()
        .filter_map(|p| {
            p.parent()
                .map(|d| fs::canonicalize(d).unwrap_or_else(|_| d.to_path_buf()))
        })
        .collect();

    let mut args: Vec<OsString> = Vec::new();
    match adapter {
        CliAdapter::Claude => {
            args.extend(
                [
                    "-p",
                    "--output-format",
                    "json",
                    "--strict-mcp-config",
                    "--no-session-persistence",
                ]
                .into_iter()
                .map(OsString::from),
            );
            for dir in &image_dirs {
                args.push(OsString::from("--add-dir"));
                args.push(dir.as_os_str().to_owned());
            }
            if read_only {
                if let Some(ws) = workspace_root {
                    args.push(OsString::from("--add-dir"));
                    args.push(ws.as_os_str().to_owned());
                    args.extend(
                        [
                            "--tools",
                            "Read,Glob,Grep",
                            "--disallowedTools",
                            "Bash,Edit,Write,MultiEdit,WebFetch,WebSearch,NotebookEdit",
                            "--permission-mode",
                            "dontAsk",
                        ]
                        .into_iter()
                        .map(OsString::from),
                    );
                } else if !staged_images.is_empty() {
                    args.extend(
                        [
                            "--tools",
                            "Read",
                            "--disallowedTools",
                            "Bash,Edit,Write,MultiEdit,WebFetch,WebSearch,NotebookEdit,Glob,Grep",
                            "--permission-mode",
                            "dontAsk",
                        ]
                        .into_iter()
                        .map(OsString::from),
                    );
                } else {
                    args.extend(
                        [
                            "--tools",
                            "",
                            "--disallowedTools",
                            "Bash,Read,Edit,Write,MultiEdit,WebFetch,WebSearch,NotebookEdit,Glob,Grep",
                        ]
                        .into_iter()
                        .map(OsString::from),
                    );
                }
            } else {
                args.extend(
                    [
                        "--tools",
                        "Read,Edit,Write,Glob,Grep",
                        "--disallowedTools",
                        "Bash,WebFetch,WebSearch,NotebookEdit",
                        "--permission-mode",
                        "acceptEdits",
                    ]
                    .into_iter()
                    .map(OsString::from),
                );
            }
            if let Some(m) = model {
                args.push(OsString::from("--model"));
                args.push(OsString::from(m));
            }
            if let Some(eff) = clamped_effort {
                args.push(OsString::from("--effort"));
                args.push(OsString::from(eff));
            }
        }
        CliAdapter::Codex => {
            args.extend(
                [
                    "exec",
                    "-s",
                    if read_only {
                        "read-only"
                    } else {
                        "workspace-write"
                    },
                    "--skip-git-repo-check",
                    "--ephemeral",
                ]
                .into_iter()
                .map(OsString::from),
            );
            for img in staged_images {
                args.push(OsString::from("-i"));
                args.push(img.as_os_str().to_owned());
            }
            if let Some(m) = model {
                args.push(OsString::from("-m"));
                args.push(OsString::from(m));
            }
            if let Some(eff) = clamped_effort {
                args.push(OsString::from("-c"));
                args.push(OsString::from(format!("model_reasoning_effort=\"{eff}\"")));
            }
            args.push(OsString::from("-"));
        }
        CliAdapter::Gemini => {
            args.extend(
                [
                    "--approval-mode",
                    if read_only { "plan" } else { "auto_edit" },
                    "--output-format",
                    "json",
                ]
                .into_iter()
                .map(OsString::from),
            );
            for dir in &image_dirs {
                args.push(OsString::from("--include-directories"));
                args.push(dir.as_os_str().to_owned());
            }
            if let Some(m) = model {
                args.push(OsString::from("-m"));
                args.push(OsString::from(m));
            }
        }
        CliAdapter::Agy => {
            args.extend(
                [
                    "--mode",
                    if read_only { "plan" } else { "accept-edits" },
                    "--output-format",
                    "json",
                ]
                .into_iter()
                .map(OsString::from),
            );
            for dir in &image_dirs {
                args.push(OsString::from("--add-dir"));
                args.push(dir.as_os_str().to_owned());
            }
            if let Some(m) = model {
                args.push(OsString::from("--model"));
                args.push(OsString::from(m));
            }
            if let Some(eff) = clamped_effort {
                args.push(OsString::from("--effort"));
                args.push(OsString::from(eff));
            }
            args.push(OsString::from("-p"));
            args.push(OsString::from("-"));
        }
        CliAdapter::Muse => {
            args.extend(
                ["exec", "--json", "--provider", "meta"]
                    .into_iter()
                    .map(OsString::from),
            );
            if let Some(ws) = workspace_root {
                args.push(OsString::from("--workspace"));
                args.push(ws.as_os_str().to_owned());
            }
            for img in staged_images {
                args.push(OsString::from("--image"));
                args.push(img.as_os_str().to_owned());
            }
            if let Some(m) = model {
                args.push(OsString::from("--model"));
                args.push(OsString::from(m));
            }
            if let Some(eff) = clamped_effort {
                args.push(OsString::from("--effort"));
                args.push(OsString::from(eff));
            }
        }
        CliAdapter::ZCode => {
            args.extend(
                [
                    "--json",
                    "--no-color",
                    "--mode",
                    if read_only { "plan" } else { "edit" },
                ]
                .into_iter()
                .map(OsString::from),
            );
            if let Some(ws) = workspace_root {
                args.push(OsString::from("--cwd"));
                args.push(ws.as_os_str().to_owned());
            }
            for img in staged_images {
                args.push(OsString::from("--attach"));
                args.push(img.as_os_str().to_owned());
            }
            if let Some(m) = model {
                args.push(OsString::from("--model"));
                args.push(OsString::from(m));
            }
        }
        CliAdapter::Grok => {
            if let Some(m) = model {
                args.push(OsString::from("-m"));
                args.push(OsString::from(m));
            }
        }
        CliAdapter::OpenCode => {
            args.push(OsString::from("run"));
            if let Some(m) = model {
                args.push(OsString::from("--model"));
                args.push(OsString::from(m));
            }
        }
        CliAdapter::Custom(_) => {}
    }

    (args, prompt.as_bytes().to_vec())
}

/// Real OS-confined multi-CLI backend built on `wingwalk-sandbox` (process-group watchdog,
/// default-deny Seatbelt/`bwrap`, optional per-job `EgressCredentialProxy`, explicit keychain opt-in).
#[derive(Clone, Debug)]
pub struct CliModelBackend {
    discovery: CliDiscovery,
    seats: Vec<SeatSpec>,
    sandbox_ctx: SandboxContext,
    egress_proxy_config: Option<EgressProxyConfig>,
    allow_keychain_opt_in: bool,
}

impl CliModelBackend {
    #[must_use]
    pub fn new(discovery: CliDiscovery, seats: Vec<SeatSpec>, sandbox_ctx: SandboxContext) -> Self {
        Self {
            discovery,
            seats,
            sandbox_ctx,
            egress_proxy_config: None,
            allow_keychain_opt_in: false,
        }
    }

    /// Configures a per-job loopback `EgressCredentialProxy` so sandboxed CLIs never see raw API keys.
    #[must_use]
    pub fn with_egress_proxy_config(mut self, config: EgressProxyConfig) -> Self {
        self.egress_proxy_config = Some(config);
        self
    }

    /// Explicitly opts into read-only macOS Keychain access for `RequiresKeychainOptIn` CLIs.
    #[must_use]
    pub const fn with_keychain_opt_in(mut self, allow: bool) -> Self {
        self.allow_keychain_opt_in = allow;
        self
    }

    fn resolve_seat_binary(&self, adapter: &CliAdapter) -> Option<PathBuf> {
        match adapter {
            CliAdapter::Custom(name) => {
                if is_disallowed_custom_binary(name) {
                    return None;
                }
                let p = Path::new(name);
                let resolved = if is_executable_file(p) {
                    p.to_path_buf()
                } else {
                    find_executable(name, self.sandbox_ctx.real_home.as_deref())?
                };
                if is_disallowed_custom_binary_path(&resolved) {
                    return None;
                }
                Some(resolved)
            }
            other => self.discovery.binary_for(other).map(Path::to_path_buf),
        }
    }
}

impl ModelBackend for CliModelBackend {
    fn available_seats(&self) -> Vec<SeatSpec> {
        self.seats
            .iter()
            .filter(|s| {
                if !s.enabled {
                    return false;
                }
                let caps = adapter_capabilities(&s.adapter);
                if caps.auth_requirement == AuthRequirement::RequiresKeychainOptIn
                    && !self.allow_keychain_opt_in
                {
                    return false;
                }
                self.resolve_seat_binary(&s.adapter).is_some()
            })
            .cloned()
            .collect()
    }

    fn invoke<'a>(
        &'a self,
        req: ModelInvokeRequest<'a>,
    ) -> BoxFuture<'a, Result<ModelInvokeResponse>> {
        Box::pin(async move {
            if let CliAdapter::Custom(ref name) = req.seat.adapter
                && is_disallowed_custom_binary(name)
            {
                return Err(CouncilError::PolicyViolation(format!(
                    "refusing disallowed shell/interpreter custom adapter `{name}`"
                )));
            }
            let caps = adapter_capabilities(&req.seat.adapter);
            if !caps.supports_images(req.staged_images.len())
                || req.staged_images.iter().any(|path| !path.is_file())
            {
                return Err(CouncilError::PolicyViolation(format!(
                    "seat `{}` cannot receive all visual evidence",
                    req.seat.id
                )));
            }
            if caps.auth_requirement == AuthRequirement::RequiresKeychainOptIn
                && !self.allow_keychain_opt_in
            {
                return Err(CouncilError::PolicyViolation(format!(
                    "seat `{}` requires explicit keychain opt-in (AuthRequirement::RequiresKeychainOptIn)",
                    req.seat.id
                )));
            }

            let bin = self
                .resolve_seat_binary(&req.seat.adapter)
                .ok_or(CouncilError::NoAvailableSeats)?;
            if matches!(req.seat.adapter, CliAdapter::Custom(_))
                && is_disallowed_custom_binary_path(&bin)
            {
                return Err(CouncilError::PolicyViolation(format!(
                    "refusing disallowed symlinked custom adapter `{}`",
                    bin.display()
                )));
            }

            let started = Instant::now();
            let started_ms = now_ms();
            let cwd = match req.workspace_root.filter(|p| p.is_dir()) {
                Some(ws) => ws,
                None if !req.read_only => {
                    return Err(CouncilError::PolicyViolation(
                        "workspace-write invocation requires an existing workspace_root".into(),
                    ));
                }
                None => req.sandbox.path(),
            };

            let (args, stdin_bytes) = build_cli_args_stdin_first(
                &req.seat.adapter,
                req.seat.model.as_deref(),
                req.seat.effort.as_deref(),
                req.prompt,
                req.staged_images,
                req.workspace_root,
                req.read_only,
            );

            // Start optional per-job loopback egress/credential proxy so raw keys never enter child env.
            let mut active_ctx = self.sandbox_ctx.clone();
            let mut env_overrides: Vec<(String, String)> = Vec::new();
            let _proxy_guard = if let Some(ref pcfg) = self.egress_proxy_config {
                let proxy = EgressCredentialProxy::start(pcfg.clone()).await?;
                let proxy_url = format!("http://127.0.0.1:{}", proxy.port());
                active_ctx = active_ctx.with_egress_proxy_port(proxy.port());
                env_overrides.push(("HTTPS_PROXY".to_owned(), proxy_url.clone()));
                env_overrides.push(("HTTP_PROXY".to_owned(), proxy_url.clone()));
                env_overrides.push(("https_proxy".to_owned(), proxy_url.clone()));
                env_overrides.push(("http_proxy".to_owned(), proxy_url));
                env_overrides.push((
                    "WINGWALK_PROXY_TOKEN".to_owned(),
                    proxy.job_token_str().to_owned(),
                ));
                Some(proxy)
            } else {
                None
            };

            if self.egress_proxy_config.is_none()
                && let Some(port) = active_ctx.egress_proxy_port
            {
                if active_ctx.blocked_bridge_ports.contains(&port) {
                    return Err(CouncilError::PolicyViolation(
                        "proxy and bridge ports overlap".into(),
                    ));
                }
                for name in ["HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"] {
                    env_overrides.push((name.into(), format!("http://127.0.0.1:{port}")));
                }
            }
            let mut extra_read_dirs = Vec::new();
            if let Some(ws) = req.workspace_root.filter(|p| p.is_dir()) {
                extra_read_dirs.push(ws.to_path_buf());
            }
            let adapter_cfg = adapter_config_dir(&req.seat.adapter);
            let sandbox_mode = if req.read_only {
                OsSandboxMode::ReadOnly {
                    sandbox_dir: req.sandbox.path(),
                    extra_read_dirs: &extra_read_dirs,
                    adapter_config_dir: adapter_cfg,
                }
            } else {
                OsSandboxMode::WorkspaceWrite {
                    sandbox_dir: req.sandbox.path(),
                    workspace_root: cwd,
                    extra_read_dirs: &extra_read_dirs,
                    adapter_config_dir: adapter_cfg,
                }
            };
            let extra = AdapterSandboxExtra {
                extra_read_files: &[],
                extra_write_dirs: &[],
                allow_keychain_read: caps.auth_requirement
                    == AuthRequirement::RequiresKeychainOptIn
                    && self.allow_keychain_opt_in,
                force_isolated_home: true,
                disable_network: !cfg!(target_os = "macos")
                    || active_ctx.egress_proxy_port.is_none(),
                env_overrides: &env_overrides,
            };

            let cmd = confined_ai_command(&active_ctx, &bin, cwd, &args, &sandbox_mode, &extra)?;

            if let Some(ref cb) = req.on_progress {
                cb(SeatProgressEntry {
                    seat_id: req.seat.id.clone(),
                    office: req.office.to_owned(),
                    adapter: req.seat.adapter.label().to_owned(),
                    model: req.seat.display_model().map(ToOwned::to_owned),
                    round: req.round,
                    state: SeatRunState::Running,
                    stance: None,
                    started_at_ms: started_ms,
                    last_activity_ms: started_ms,
                    bytes_received: 0,
                    last_note: "Starting…".to_owned(),
                });
            }

            let seat_id = req.seat.id.clone();
            let office = req.office.to_owned();
            let adapter_lbl = req.seat.adapter.label().to_owned();
            let model_opt = req.seat.display_model().map(ToOwned::to_owned);
            let round = req.round;
            let cb_opt = req.on_progress.clone();

            let watchdog = StreamingWatchdog {
                wall_timeout: req.timeout.max(Duration::from_millis(1)),
                idle_warn: req.idle_warn.max(Duration::from_secs(2)),
                heartbeat_interval: req.heartbeat_interval.max(Duration::from_millis(50)),
            };

            let res = run_command_streaming(
                cmd,
                Some(&stdin_bytes),
                watchdog,
                req.cancel_rx,
                req.extra_wait_secs,
                move |prog| {
                    if let Some(ref cb) = cb_opt {
                        let now = now_ms();
                        cb(SeatProgressEntry {
                            seat_id: seat_id.clone(),
                            office: office.clone(),
                            adapter: adapter_lbl.clone(),
                            model: model_opt.clone(),
                            round,
                            state: if prog.is_idle_warning {
                                SeatRunState::IdleWarn
                            } else {
                                SeatRunState::Running
                            },
                            stance: None,
                            started_at_ms: started_ms,
                            last_activity_ms: now.saturating_sub(prog.idle_secs * 1000),
                            bytes_received: prog.bytes_received,
                            last_note: if prog.snippet.is_empty() {
                                format!("{} B received", prog.bytes_received)
                            } else {
                                prog.snippet
                            },
                        });
                    }
                },
            )
            .await;

            let emit_terminal = |state: SeatRunState, bytes: usize, note: String| {
                if let Some(ref cb) = req.on_progress {
                    cb(SeatProgressEntry {
                        seat_id: req.seat.id.clone(),
                        office: req.office.to_owned(),
                        adapter: req.seat.adapter.label().to_owned(),
                        model: req.seat.display_model().map(ToOwned::to_owned),
                        round: req.round,
                        state,
                        stance: None,
                        started_at_ms: started_ms,
                        last_activity_ms: now_ms(),
                        bytes_received: bytes,
                        last_note: sanitize_text(&note, 120),
                    });
                }
            };

            match res {
                Ok((code, stdout, stderr)) => {
                    if req.seat.adapter == CliAdapter::Agy
                        && (code == 78
                            || stdout.contains("AGY_AUTH_BREAKER_OPEN")
                            || stderr.contains("AGY_AUTH_BREAKER_OPEN"))
                    {
                        let err = CouncilError::AuthExpired {
                            seat_id: req.seat.id.clone(),
                            detail: "guarded authentication unavailable".into(),
                        };
                        emit_terminal(
                            SeatRunState::Failed,
                            stdout.len() + stderr.len(),
                            err.to_string(),
                        );
                        return Err(err);
                    }
                    if code != 0 {
                        let err = classify_cli_failure(&req.seat.id, code, &stdout, &stderr);
                        emit_terminal(
                            SeatRunState::Failed,
                            stdout.len() + stderr.len(),
                            err.to_string(),
                        );
                        return Err(err);
                    }
                    emit_terminal(
                        SeatRunState::Completed,
                        stdout.len(),
                        "Completed".to_owned(),
                    );
                    Ok(ModelInvokeResponse {
                        raw_stdout: stdout,
                        raw_stderr: stderr,
                        elapsed_ms: started.elapsed().as_millis() as u64,
                        resolved_model: req.seat.display_model().map(ToOwned::to_owned),
                    })
                }
                Err(wingwalk_sandbox::SandboxError::Canceled) => {
                    emit_terminal(SeatRunState::Canceled, 0, "Canceled".to_owned());
                    Err(CouncilError::Canceled)
                }
                Err(wingwalk_sandbox::SandboxError::Timeout(secs)) => {
                    let err = CouncilError::Timeout {
                        seat_id: req.seat.id.clone(),
                        elapsed_secs: secs,
                    };
                    emit_terminal(SeatRunState::Failed, 0, err.to_string());
                    Err(err)
                }
                Err(other) => {
                    let err = CouncilError::Sandbox(other);
                    emit_terminal(SeatRunState::Failed, 0, err.to_string());
                    Err(err)
                }
            }
        })
    }
}

fn adapter_config_dir(adapter: &CliAdapter) -> Option<&'static str> {
    match adapter {
        CliAdapter::Claude => Some(".claude"),
        CliAdapter::Codex => Some(".codex"),
        CliAdapter::Gemini | CliAdapter::Agy => Some(".gemini"),
        CliAdapter::Muse => Some(".config/muse"),
        CliAdapter::ZCode => Some(".zcode"),
        CliAdapter::Grok => Some(".grok"),
        CliAdapter::OpenCode => Some(".config/opencode"),
        CliAdapter::Custom(_) => None,
    }
}

/// Recorded low-level invocation captured by [`MockModelBackend`] for strict sim-live parity tests.
#[derive(Clone, Debug)]
pub struct RecordedInvocation {
    pub seat_id: String,
    pub office: String,
    pub round: u8,
    pub prompt: String,
    pub staged_images: Vec<PathBuf>,
    pub staged_session_json: Option<PathBuf>,
    pub sandbox_root: PathBuf,
    pub read_only: bool,
}

/// Scripted behavior for one seat (or one invocation) inside [`MockModelBackend`].
#[derive(Clone, Debug)]
pub enum MockBehavior {
    /// Returns raw stdout string (parsed by the REAL `extract_json_object` + strict schema parser!).
    ReturnRaw(String),
    /// Sleeps `delay` (respecting `cancel_rx` cleanly!), then returns `raw`.
    DelayThenRaw { delay: Duration, raw: String },
    /// Simulates HTTP 429 rate-limit response (trips circuit breaker).
    RateLimited { retry_after_ms: u64, detail: String },
    /// Simulates expired auth token (trips circuit breaker).
    AuthExpired(String),
    /// Simulates timeout error.
    Timeout(u64),
}

type MockScriptMap = BTreeMap<(String, u8), Vec<MockBehavior>>;

/// Deterministic mock [`ModelBackend`] that runs the **EXACT SAME** `ContextBudgetAllocator`,
/// `RouterStateStore` (`D_n` derangement), `CircuitBreakerRegistry`, JSON parser, strict majority,
/// and evidence-aware Murderboard R2 as [`CliModelBackend`] — guaranteeing 100% sim-live parity!
#[derive(Clone, Debug)]
pub struct MockModelBackend {
    seats: Vec<SeatSpec>,
    default_delay: Duration,
    /// Per `(seat_id, round)` scripted response overrides (round `0` matches any round).
    scripts: Arc<Mutex<MockScriptMap>>,
    record: bool,
    recorded: Arc<Mutex<Vec<RecordedInvocation>>>,
    call_counter: Arc<AtomicUsize>,
}

impl Default for MockModelBackend {
    fn default() -> Self {
        Self::new(Self::default_seats())
    }
}

impl MockModelBackend {
    #[must_use]
    pub fn default_seats() -> Vec<SeatSpec> {
        vec![
            SeatSpec {
                id: "sim-claude".into(),
                vendor: "anthropic".into(),
                adapter: CliAdapter::Claude,
                model: Some("sim-claude-sonnet".into()),
                detected_model: None,
                effort: None,
                timeout_secs: 60,
                enabled: true,
            },
            SeatSpec {
                id: "sim-codex".into(),
                vendor: "openai".into(),
                adapter: CliAdapter::Codex,
                model: Some("sim-codex-gpt".into()),
                detected_model: None,
                effort: None,
                timeout_secs: 60,
                enabled: true,
            },
            SeatSpec {
                id: "sim-gemini".into(),
                vendor: "google".into(),
                adapter: CliAdapter::Gemini,
                model: Some("sim-gemini-pro".into()),
                detected_model: None,
                effort: None,
                timeout_secs: 60,
                enabled: true,
            },
        ]
    }

    #[must_use]
    pub fn new(seats: Vec<SeatSpec>) -> Self {
        Self {
            seats,
            default_delay: Duration::ZERO,
            scripts: Arc::new(Mutex::new(BTreeMap::new())),
            record: true,
            recorded: Arc::new(Mutex::new(Vec::new())),
            call_counter: Arc::new(AtomicUsize::new(0)),
        }
    }

    #[must_use]
    pub const fn without_recording(mut self) -> Self {
        self.record = false;
        self
    }

    #[must_use]
    pub const fn with_delay(mut self, delay: Duration) -> Self {
        self.default_delay = delay;
        self
    }

    /// Enqueues a scripted [`MockBehavior`] for `(seat_id, round)` (`round = 0` matches any round).
    pub fn push_script(&self, seat_id: impl Into<String>, round: u8, behavior: MockBehavior) {
        let mut guard = self.scripts.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .entry((seat_id.into(), round))
            .or_default()
            .push(behavior);
    }

    /// Returns all low-level invocations received (exact prompts, staged sandbox paths, etc.).
    #[must_use]
    pub fn recorded_invocations(&self) -> Vec<RecordedInvocation> {
        self.recorded
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn next_behavior(&self, seat_id: &str, round: u8) -> Option<MockBehavior> {
        let mut guard = self.scripts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(q) = guard.get_mut(&(seat_id.to_owned(), round))
            && !q.is_empty()
        {
            return Some(q.remove(0));
        }
        if let Some(q) = guard.get_mut(&(seat_id.to_owned(), 0))
            && !q.is_empty()
        {
            return Some(q.remove(0));
        }
        None
    }
}

impl ModelBackend for MockModelBackend {
    fn available_seats(&self) -> Vec<SeatSpec> {
        self.seats.iter().filter(|s| s.enabled).cloned().collect()
    }

    fn invoke<'a>(
        &'a self,
        mut req: ModelInvokeRequest<'a>,
    ) -> BoxFuture<'a, Result<ModelInvokeResponse>> {
        Box::pin(async move {
            let started = Instant::now();
            let started_ms = now_ms();
            let _call_n = self.call_counter.fetch_add(1, Ordering::Relaxed);

            if *req.cancel_rx.borrow() {
                return Err(CouncilError::Canceled);
            }

            if self.record {
                let mut rec = self.recorded.lock().unwrap_or_else(|e| e.into_inner());
                if rec.len() >= 64 {
                    rec.remove(0);
                }
                rec.push(RecordedInvocation {
                    seat_id: req.seat.id.clone(),
                    office: req.office.to_owned(),
                    round: req.round,
                    prompt: req.prompt.to_owned(),
                    staged_images: req.staged_images.to_vec(),
                    staged_session_json: req.staged_session_json.map(Path::to_path_buf),
                    sandbox_root: req.sandbox.path().to_path_buf(),
                    read_only: req.read_only,
                });
            }

            if let Some(ref cb) = req.on_progress {
                cb(SeatProgressEntry {
                    seat_id: req.seat.id.clone(),
                    office: req.office.to_owned(),
                    adapter: req.seat.adapter.label().to_owned(),
                    model: req.seat.display_model().map(ToOwned::to_owned),
                    round: req.round,
                    state: SeatRunState::Running,
                    stance: None,
                    started_at_ms: started_ms,
                    last_activity_ms: started_ms,
                    bytes_received: 0,
                    last_note: "Analyzing…".to_owned(),
                });
            }

            let behavior = self
                .next_behavior(&req.seat.id, req.round)
                .unwrap_or_else(|| {
                    let raw = default_mock_json(req.office, req.round, req.read_only, req.prompt);
                    if self.default_delay.is_zero() {
                        MockBehavior::ReturnRaw(raw)
                    } else {
                        MockBehavior::DelayThenRaw {
                            delay: self.default_delay,
                            raw,
                        }
                    }
                });

            let raw_stdout = match behavior {
                MockBehavior::ReturnRaw(s) => s,
                MockBehavior::DelayThenRaw { delay, raw } => {
                    sleep_cancellable(delay, &mut req.cancel_rx).await?;
                    raw
                }
                MockBehavior::RateLimited {
                    retry_after_ms,
                    detail,
                } => {
                    return Err(CouncilError::RateLimited {
                        seat_id: req.seat.id.clone(),
                        retry_after_ms,
                        detail,
                    });
                }
                MockBehavior::AuthExpired(detail) => {
                    return Err(CouncilError::AuthExpired {
                        seat_id: req.seat.id.clone(),
                        detail,
                    });
                }
                MockBehavior::Timeout(secs) => {
                    return Err(CouncilError::Timeout {
                        seat_id: req.seat.id.clone(),
                        elapsed_secs: secs,
                    });
                }
            };

            if *req.cancel_rx.borrow() {
                return Err(CouncilError::Canceled);
            }

            if let Some(ref cb) = req.on_progress {
                let end_ms = now_ms();
                cb(SeatProgressEntry {
                    seat_id: req.seat.id.clone(),
                    office: req.office.to_owned(),
                    adapter: req.seat.adapter.label().to_owned(),
                    model: req.seat.display_model().map(ToOwned::to_owned),
                    round: req.round,
                    state: SeatRunState::Completed,
                    stance: None,
                    started_at_ms: started_ms,
                    last_activity_ms: end_ms,
                    bytes_received: raw_stdout.len(),
                    last_note: sanitize_text("Completed", 64),
                });
            }

            Ok(ModelInvokeResponse {
                raw_stdout,
                raw_stderr: String::new(),
                elapsed_ms: started.elapsed().as_millis() as u64,
                resolved_model: req.seat.display_model().map(ToOwned::to_owned),
            })
        })
    }
}

async fn sleep_cancellable(delay: Duration, cancel_rx: &mut watch::Receiver<bool>) -> Result<()> {
    let sleep = tokio::time::sleep(delay);
    tokio::pin!(sleep);
    let mut cancel_closed = false;
    loop {
        if *cancel_rx.borrow() {
            return Err(CouncilError::Canceled);
        }
        tokio::select! {
            _ = &mut sleep => return Ok(()),
            res = cancel_rx.changed(), if !cancel_closed => {
                match res {
                    Ok(()) if *cancel_rx.borrow() => return Err(CouncilError::Canceled),
                    Ok(()) => {}
                    Err(_) => cancel_closed = true,
                }
            }
        }
    }
}

fn default_mock_json(office: &str, round: u8, read_only: bool, prompt: &str) -> String {
    if !read_only {
        return serde_json::json!({
            "applied": true,
            "summary": format!("Applied minimal verified patch ({office})."),
            "filesModified": ["src/lib.rs"],
            "verificationNote": "focused unit tests passed",
            "requiresRelaunch": false
        })
        .to_string();
    }
    if round == 2 && prompt.contains("Murderboard Cross-Examination") {
        return serde_json::json!({
            "verdict": "approve",
            "headline": format!("{office} verified proposal"),
            "whatHappened": format!("{office} cross-checked evidence and confirmed the fix plan."),
            "severity": "warn",
            "amendment": "",
            "objections": []
        })
        .to_string();
    }
    let is_warn = prompt.contains("\"isWarningOrError\":true");
    serde_json::json!({
        "headline": if is_warn { format!("{office} diagnosis: actionable defect") } else { format!("{office} inspection: healthy") },
        "whatHappened": format!("{office} inspected the nonce-fenced telemetry and visual context."),
        "severity": if is_warn { "warn" } else { "info" },
        "canFix": is_warn,
        "fixTitle": if is_warn { "Apply minimal verified fix" } else { "No code change needed" },
        "fixPlan": if is_warn { format!("[{office}] Patch root cause and add regression test.") } else { String::new() },
        "requiresRelaunch": false,
        "questionForUser": "",
        "evidenceRefs": ["src/lib.rs"]
    })
    .to_string()
}
