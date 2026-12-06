#![forbid(unsafe_code)]

//! Typed CLI parser & command executor for `wingwalk` (`L4`).
//!
//! Supported subcommands: `app`, `init`, `serve`, `key`, `security`, `nmh-install`, `migrate`, `clean`.
//! Legacy `hud` subcommand is explicitly retired and rejected.

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use thiserror::Error;
use wingwalk_app::{AppLaunchArgs, LauncherError, run_app};
use wingwalk_auth::{WebAuthnManager, WebAuthnPolicy, load_keys, verify_git_signed_head};
use wingwalk_bridge::{BridgeServer, BridgeServerConfig};
use wingwalk_core::SystemClock;
use wingwalk_core::config::{
    CONFIG_SCHEMA_VERSION, WebAuthnMode, WingwalkConfig, detect_stack, stack_defaults,
};
use wingwalk_core::crypto::random_hex;
use wingwalk_core::migrate::{migrate_v1_config_dir, migrate_v1_wingwalk_toml};
use wingwalk_nmh::{NmhBrowser, generate_nmh_manifest, manifest_install_path};
use wingwalk_repair::{
    DEFAULT_BACKUP_TTL_MS, SystemProcessLiveness, audit_repo_for_github_push,
    gc_orphaned_worktrees_and_backups,
};
use wingwalk_sandbox::{ensure_private_dir, write_private_file};
use wingwalk_studio::{ProjectProfile, StudioActor, StudioActorHandle};

/// CLI parsing & execution errors.
#[derive(Debug, Error)]
pub enum CliError {
    #[error("{0}")]
    Usage(String),

    #[error(
        "the legacy `hud` subcommand has been removed; use `wingwalk app` or embed the `wingwalk-egui` crate"
    )]
    RetiredHudSubcommand,

    #[error("security audit failed: {0}")]
    AuditFailed(String),

    #[error("launcher error: {0}")]
    Launcher(#[from] LauncherError),

    #[error("core error: {0}")]
    Core(#[from] wingwalk_core::CoreError),

    #[error("auth error: {0}")]
    Auth(#[from] wingwalk_auth::AuthError),

    #[error("repair error: {0}")]
    Repair(#[from] wingwalk_repair::RepairError),

    #[error("bridge error: {0}")]
    Bridge(#[from] wingwalk_bridge::BridgeError),

    #[error("nmh error: {0}")]
    Nmh(#[from] wingwalk_nmh::NmhError),

    #[error("sandbox error: {0}")]
    Sandbox(#[from] wingwalk_sandbox::SandboxError),

    #[error("studio error: {0}")]
    Studio(#[from] wingwalk_studio::StudioError),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("toml error: {0}")]
    Toml(#[from] toml::ser::Error),

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, CliError>;

/// Sub-action for `wingwalk-v2 key`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeySubcommand {
    List,
    Status,
}

/// Sub-action for `wingwalk-v2 security`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecuritySubcommand {
    Audit,
    VerifyHead { allowed_signers: Option<PathBuf> },
}

/// Target browser selection for `wingwalk-v2 nmh-install`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NmhBrowserTarget {
    All,
    One(NmhBrowser),
}

/// Complete typed command set for `wingwalk` (explicitly excluding legacy `hud`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CliCommand {
    App(AppLaunchArgs),
    Init {
        workspace: PathBuf,
        output: Option<PathBuf>,
        force: bool,
    },
    Serve {
        workspace: PathBuf,
        port: u16,
        allow_mutations: bool,
        webauthn_mode: WebAuthnMode,
    },
    Key {
        action: KeySubcommand,
        keys_path: Option<PathBuf>,
    },
    Security {
        action: SecuritySubcommand,
        workspace: PathBuf,
    },
    NmhInstall {
        extension_id: String,
        binary_path: PathBuf,
        browser: NmhBrowserTarget,
        home_override: Option<PathBuf>,
        dry_run: bool,
    },
    Migrate {
        config_dir: PathBuf,
        workspace: Option<PathBuf>,
        dry_run: bool,
    },
    Clean {
        workspace: PathBuf,
        journal_dir: PathBuf,
        ttl_hours: u64,
    },
}

/// Parses CLI arguments (excluding `argv[0]`) into a strongly typed [`CliCommand`].
pub fn parse_cli_args<I, S>(args: I) -> Result<CliCommand>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let items: Vec<String> = args.into_iter().map(|s| s.as_ref().to_owned()).collect();
    let Some(sub) = items.first().map(String::as_str) else {
        return Err(CliError::Usage(usage_text()));
    };
    let rest = &items[1..];

    match sub {
        "hud" => Err(CliError::RetiredHudSubcommand),
        "-h" | "--help" | "help" => Err(CliError::Usage(usage_text())),
        "app" => parse_app(rest),
        "init" => parse_init(rest),
        "serve" => parse_serve(rest),
        "key" => parse_key(rest),
        "security" => parse_security(rest),
        "nmh-install" => parse_nmh_install(rest),
        "migrate" => parse_migrate(rest),
        "clean" => parse_clean(rest),
        other => Err(CliError::Usage(format!(
            "unknown subcommand `{other}`\n\n{}",
            usage_text()
        ))),
    }
}

fn usage_text() -> String {
    "Usage: wingwalk <subcommand> [options]\n\
     Subcommands:\n\
       app          Launch Wingwalk Studio\n\
       init         Initialize a hardened v2 wingwalk.toml\n\
       serve        Run the Protocol v2 localhost HTTP/SSE bridge\n\
       key          Inspect enrolled FIDO2/WebAuthn keys (`list` | `status`)\n\
       security     Run clean-room audit (`audit`) or signed-HEAD check (`verify-head`)\n\
       nmh-install  Generate/install pinned Chrome Native Messaging Host manifests\n\
       migrate      Migrate legacy v1 config/keys or workspace `wingwalk.toml` to v2 (`--workspace`, `--config-dir`, `--dry-run`)\n\
       clean        Garbage-collect dead-PID wingwalk worktrees and expired backups"
        .to_owned()
}

fn next_val<'a>(args: &'a [String], idx: &mut usize, flag: &str) -> Result<&'a str> {
    *idx += 1;
    args.get(*idx)
        .map(String::as_str)
        .ok_or_else(|| CliError::Usage(format!("missing value for `{flag}`")))
}

fn parse_app(args: &[String]) -> Result<CliCommand> {
    let parsed = AppLaunchArgs::parse(args).map_err(|e| match e {
        LauncherError::Usage(msg) => CliError::Usage(msg),
        other => CliError::Launcher(other),
    })?;
    Ok(CliCommand::App(parsed))
}

fn parse_init(args: &[String]) -> Result<CliCommand> {
    let mut workspace = PathBuf::from(".");
    let mut output = None;
    let mut force = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                return Err(CliError::Usage(
                    "Usage: wingwalk init [--workspace <dir>] [--output <file>] [--force]".into(),
                ));
            }
            "--workspace" => workspace = PathBuf::from(next_val(args, &mut i, "--workspace")?),
            "--output" => output = Some(PathBuf::from(next_val(args, &mut i, "--output")?)),
            "--force" => force = true,
            other => return Err(CliError::Usage(format!("unknown `init` flag `{other}`"))),
        }
        i += 1;
    }
    Ok(CliCommand::Init {
        workspace,
        output,
        force,
    })
}

fn parse_serve(args: &[String]) -> Result<CliCommand> {
    let mut workspace = PathBuf::from(".");
    let mut port = 0_u16;
    let mut allow_mutations = false;
    let mut webauthn_mode = WebAuthnMode::Strict;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                return Err(CliError::Usage(
                    "Usage: wingwalk serve [--workspace <dir>] [--port <u16>] [--allow-mutations] [--webauthn-mode strict|gates-only|off]".into(),
                ));
            }
            "--workspace" => workspace = PathBuf::from(next_val(args, &mut i, "--workspace")?),
            "--port" => {
                let raw = next_val(args, &mut i, "--port")?;
                port = raw
                    .parse::<u16>()
                    .map_err(|_| CliError::Usage(format!("invalid --port `{raw}`")))?;
            }
            "--allow-mutations" => allow_mutations = true,
            "--webauthn-mode" => {
                let raw = next_val(args, &mut i, "--webauthn-mode")?;
                webauthn_mode = match raw {
                    "strict" => WebAuthnMode::Strict,
                    "gates-only" | "gates_only" => WebAuthnMode::GatesOnly,
                    "off" => WebAuthnMode::Off,
                    _ => {
                        return Err(CliError::Usage(format!(
                            "invalid --webauthn-mode `{raw}` (expected strict|gates-only|off)"
                        )));
                    }
                };
            }
            other => return Err(CliError::Usage(format!("unknown `serve` flag `{other}`"))),
        }
        i += 1;
    }
    Ok(CliCommand::Serve {
        workspace,
        port,
        allow_mutations,
        webauthn_mode,
    })
}

fn parse_key(args: &[String]) -> Result<CliCommand> {
    let Some(first) = args.first().map(String::as_str) else {
        return Err(CliError::Usage(
            "Usage: wingwalk key <list|status> [--keys-path <file>]".into(),
        ));
    };
    if matches!(first, "-h" | "--help") {
        return Err(CliError::Usage(
            "Usage: wingwalk key <list|status> [--keys-path <file>]".into(),
        ));
    }
    let action = match first {
        "list" => KeySubcommand::List,
        "status" => KeySubcommand::Status,
        other => return Err(CliError::Usage(format!("unknown `key` action `{other}`"))),
    };
    let mut keys_path = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                return Err(CliError::Usage(
                    "Usage: wingwalk key <list|status> [--keys-path <file>]".into(),
                ));
            }
            "--keys-path" => {
                keys_path = Some(PathBuf::from(next_val(args, &mut i, "--keys-path")?))
            }
            other => return Err(CliError::Usage(format!("unknown `key` flag `{other}`"))),
        }
        i += 1;
    }
    Ok(CliCommand::Key { action, keys_path })
}

fn parse_security(args: &[String]) -> Result<CliCommand> {
    let Some(first) = args.first().map(String::as_str) else {
        return Err(CliError::Usage(
            "Usage: wingwalk security <audit|verify-head> [--workspace <dir>] [--allowed-signers <file>]".into(),
        ));
    };
    if matches!(first, "-h" | "--help") {
        return Err(CliError::Usage(
            "Usage: wingwalk security <audit|verify-head> [--workspace <dir>] [--allowed-signers <file>]".into(),
        ));
    }
    let mut workspace = PathBuf::from(".");
    let mut allowed_signers = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                return Err(CliError::Usage(
                    "Usage: wingwalk security <audit|verify-head> [--workspace <dir>] [--allowed-signers <file>]".into(),
                ));
            }
            "--workspace" => workspace = PathBuf::from(next_val(args, &mut i, "--workspace")?),
            "--allowed-signers" => {
                allowed_signers = Some(PathBuf::from(next_val(args, &mut i, "--allowed-signers")?))
            }
            other => {
                return Err(CliError::Usage(format!(
                    "unknown `security` flag `{other}`"
                )));
            }
        }
        i += 1;
    }
    let action = match first {
        "audit" => SecuritySubcommand::Audit,
        "verify-head" => SecuritySubcommand::VerifyHead { allowed_signers },
        other => {
            return Err(CliError::Usage(format!(
                "unknown `security` action `{other}`"
            )));
        }
    };
    Ok(CliCommand::Security { action, workspace })
}

fn parse_nmh_install(args: &[String]) -> Result<CliCommand> {
    let mut extension_id = None;
    let mut binary_path = None;
    let mut browser = NmhBrowserTarget::All;
    let mut home_override = None;
    let mut dry_run = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                return Err(CliError::Usage(
                    "Usage: wingwalk nmh-install --extension-id <id> --binary <abs-path> [--browser all|chrome|chromium|arc|brave] [--home <dir>] [--dry-run]".into(),
                ));
            }
            "--extension-id" => {
                extension_id = Some(next_val(args, &mut i, "--extension-id")?.to_owned())
            }
            "--binary" => binary_path = Some(PathBuf::from(next_val(args, &mut i, "--binary")?)),
            "--browser" => {
                let raw = next_val(args, &mut i, "--browser")?;
                browser = match raw.to_ascii_lowercase().as_str() {
                    "all" => NmhBrowserTarget::All,
                    "chrome" => NmhBrowserTarget::One(NmhBrowser::Chrome),
                    "chromium" => NmhBrowserTarget::One(NmhBrowser::Chromium),
                    "arc" => NmhBrowserTarget::One(NmhBrowser::Arc),
                    "brave" => NmhBrowserTarget::One(NmhBrowser::Brave),
                    _ => return Err(CliError::Usage(format!("unknown --browser `{raw}`"))),
                };
            }
            "--home" => home_override = Some(PathBuf::from(next_val(args, &mut i, "--home")?)),
            "--dry-run" => dry_run = true,
            other => {
                return Err(CliError::Usage(format!(
                    "unknown `nmh-install` flag `{other}`"
                )));
            }
        }
        i += 1;
    }
    let extension_id = extension_id
        .ok_or_else(|| CliError::Usage("nmh-install requires --extension-id <id>".into()))?;
    let binary_path = binary_path
        .ok_or_else(|| CliError::Usage("nmh-install requires --binary <abs-path>".into()))?;
    Ok(CliCommand::NmhInstall {
        extension_id,
        binary_path,
        browser,
        home_override,
        dry_run,
    })
}

fn parse_migrate(args: &[String]) -> Result<CliCommand> {
    let mut config_dir = default_config_dir();
    let mut workspace = None;
    let mut dry_run = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                return Err(CliError::Usage(
                    "Usage: wingwalk migrate [--config-dir <dir>] [--workspace <dir>] [--dry-run]"
                        .into(),
                ));
            }
            "--config-dir" => config_dir = PathBuf::from(next_val(args, &mut i, "--config-dir")?),
            "--workspace" => {
                workspace = Some(PathBuf::from(next_val(args, &mut i, "--workspace")?))
            }
            "--dry-run" => dry_run = true,
            other => return Err(CliError::Usage(format!("unknown `migrate` flag `{other}`"))),
        }
        i += 1;
    }
    Ok(CliCommand::Migrate {
        config_dir,
        workspace,
        dry_run,
    })
}

fn parse_clean(args: &[String]) -> Result<CliCommand> {
    let mut workspace = PathBuf::from(".");
    let mut journal_dir = default_config_dir().join("journal");
    let mut ttl_hours = DEFAULT_BACKUP_TTL_MS / (3600 * 1000);
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                return Err(CliError::Usage(
                    "Usage: wingwalk clean [--workspace <dir>] [--journal-dir <dir>] [--ttl-hours <u64>]".into(),
                ));
            }
            "--workspace" => workspace = PathBuf::from(next_val(args, &mut i, "--workspace")?),
            "--journal-dir" => {
                journal_dir = PathBuf::from(next_val(args, &mut i, "--journal-dir")?)
            }
            "--ttl-hours" => {
                let raw = next_val(args, &mut i, "--ttl-hours")?;
                ttl_hours = raw
                    .parse::<u64>()
                    .map_err(|_| CliError::Usage(format!("invalid --ttl-hours `{raw}`")))?;
            }
            other => return Err(CliError::Usage(format!("unknown `clean` flag `{other}`"))),
        }
        i += 1;
    }
    Ok(CliCommand::Clean {
        workspace,
        journal_dir,
        ttl_hours,
    })
}

fn default_config_dir() -> PathBuf {
    wingwalk_sandbox::home_dir()
        .map(|h| h.join(".config").join("wingwalk"))
        .unwrap_or_else(|| PathBuf::from(".wingwalk"))
}

/// Executes a parsed [`CliCommand`] synchronously or against the provided runtime for long-lived commands.
pub fn execute_sync_command(cmd: &CliCommand) -> Result<String> {
    match cmd {
        CliCommand::Init {
            workspace,
            output,
            force,
        } => {
            let preset = detect_stack(workspace);
            let mut cfg = WingwalkConfig {
                schema_version: CONFIG_SCHEMA_VERSION,
                ..Default::default()
            };
            cfg.wingwalk.workspace = workspace.clone();
            let (exts, verify_cmd, build_cmd) = stack_defaults(preset);
            cfg.repair.preset = preset;
            cfg.repair.allowed_extensions = exts;
            cfg.repair.verify_cmd = verify_cmd;
            cfg.repair.build_cmd = build_cmd;
            cfg.repair.auto_test_in_worktree = false;

            let dest = output
                .clone()
                .unwrap_or_else(|| workspace.join("wingwalk.toml"));
            if dest.exists() && !force {
                return Err(CliError::Usage(format!(
                    "refusing to overwrite existing {} (pass --force)",
                    dest.display()
                )));
            }
            let rendered = toml::to_string_pretty(&cfg)?;
            if dest.exists() {
                fs::write(&dest, rendered.as_bytes())?;
            } else {
                write_private_file(&dest, rendered.as_bytes())?;
            }
            Ok(format!(
                "Initialized v{CONFIG_SCHEMA_VERSION} config ({preset:?}) at {}",
                dest.display()
            ))
        }
        CliCommand::Key { action, keys_path } => {
            let path = keys_path
                .clone()
                .unwrap_or_else(|| default_config_dir().join("keys.toml"));
            let keys = load_keys(&path)?;
            match action {
                KeySubcommand::List => Ok(serde_json::to_string_pretty(&keys)?),
                KeySubcommand::Status => Ok(format!(
                    "keys_path={} enrolled={} attested={}",
                    path.display(),
                    keys.len(),
                    keys.iter().filter(|k| k.attestation_verified).count()
                )),
            }
        }
        CliCommand::Security { action, workspace } => match action {
            SecuritySubcommand::Audit => {
                let audit = audit_repo_for_github_push(workspace)?;
                if !audit.clean {
                    return Err(CliError::AuditFailed(audit.findings.join("; ")));
                }
                Ok(format!(
                    "clean-room audit PASS (branch={}, remote={}, dirty={})",
                    audit.branch,
                    audit.remote,
                    audit.dirty_files.len()
                ))
            }
            SecuritySubcommand::VerifyHead { allowed_signers } => {
                let proof = verify_git_signed_head(workspace, allowed_signers.as_deref(), None)?;
                Ok(format!(
                    "signed HEAD verified: head={} tree={}",
                    proof.head_oid, proof.tree_oid
                ))
            }
        },
        CliCommand::NmhInstall {
            extension_id,
            binary_path,
            browser,
            home_override,
            dry_run,
        } => {
            let manifest = generate_nmh_manifest(extension_id, binary_path)?;
            let rendered = serde_json::to_string_pretty(&manifest)?;
            let home = home_override
                .clone()
                .or_else(wingwalk_sandbox::home_dir)
                .ok_or_else(|| CliError::Usage("cannot resolve HOME directory".into()))?;
            let browsers: &[NmhBrowser] = match browser {
                NmhBrowserTarget::All => NmhBrowser::ALL,
                NmhBrowserTarget::One(b) => std::slice::from_ref(b),
            };
            let mut installed = Vec::new();
            for &b in browsers {
                let dest = manifest_install_path(b, &home);
                if !dry_run {
                    if let Some(parent) = dest.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    fs::write(&dest, rendered.as_bytes())?;
                }
                installed.push(dest.display().to_string());
            }
            let mode = if *dry_run { "dry-run" } else { "installed" };
            Ok(format!("nmh-install ({mode}): {}", installed.join(", ")))
        }
        CliCommand::Migrate {
            config_dir,
            workspace,
            dry_run,
        } => {
            if let Some(ws) = workspace {
                let toml_path = ws.join("wingwalk.toml");
                let meta = match fs::symlink_metadata(&toml_path) {
                    Ok(m) => m,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        return Ok(format!(
                            "migrate ({}): no wingwalk.toml found in {}",
                            if *dry_run { "dry-run" } else { "workspace" },
                            ws.display()
                        ));
                    }
                    Err(e) => return Err(e.into()),
                };
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(CliError::Usage(format!(
                        "refusing to migrate non-regular or symlinked config: {}",
                        toml_path.display()
                    )));
                }
                let raw = fs::read_to_string(&toml_path)?;
                let (migrated, warnings) = migrate_v1_wingwalk_toml(&raw)?;
                if *dry_run {
                    return Ok(format!(
                        "migrate dry-run ({}): would migrate {} (warnings={})",
                        ws.display(),
                        toml_path.display(),
                        warnings.len()
                    ));
                }
                let backup_path = ws.join(".wingwalk.toml.v1.bak");
                if !backup_path.exists() {
                    write_private_file(&backup_path, raw.as_bytes())?;
                }
                let tmp_path = ws.join(format!(".wingwalk.toml.tmp-{}", random_hex(6)));
                write_private_file(&tmp_path, migrated.as_bytes())?;
                fs::rename(&tmp_path, &toml_path)?;
                return Ok(format!(
                    "migrated workspace config {} (warnings={})",
                    toml_path.display(),
                    warnings.len()
                ));
            }
            if *dry_run {
                let mut candidates = Vec::new();
                for name in ["wingwalk.toml", "keys.toml"] {
                    let p = config_dir.join(name);
                    if p.is_file() {
                        candidates.push(p.display().to_string());
                    }
                }
                return Ok(format!(
                    "migrate dry-run ({}): would inspect [{}]",
                    config_dir.display(),
                    candidates.join(", ")
                ));
            }
            let report = migrate_v1_config_dir(config_dir)?;
            Ok(format!(
                "migrated files={} removed_stale_artifacts={}",
                report.migrated_files.len(),
                report.removed_stale_artifacts.len()
            ))
        }
        CliCommand::Clean {
            workspace,
            journal_dir,
            ttl_hours,
        } => {
            let ttl_ms = ttl_hours.saturating_mul(3600).saturating_mul(1000);
            let report = gc_orphaned_worktrees_and_backups(
                workspace,
                journal_dir,
                ttl_ms,
                &SystemClock,
                &SystemProcessLiveness,
            )?;
            Ok(format!(
                "cleaned worktrees={} backups={} (kept live worktrees={}, active backups={})",
                report.pruned_worktrees.len(),
                report.pruned_backups.len(),
                report.skipped_live_worktrees.len(),
                report.skipped_active_backups.len()
            ))
        }
        CliCommand::App(app_args) => {
            run_app(app_args.clone())?;
            Ok("wingwalk-app exited cleanly".to_owned())
        }
        CliCommand::Serve { .. } => Err(CliError::Usage(
            "async command must be executed via `execute_async_command`".into(),
        )),
    }
}

/// Executes long-running async CLI commands (`serve`, `app`) on a Tokio runtime.
pub async fn execute_async_command(cmd: CliCommand) -> Result<String> {
    match cmd {
        CliCommand::Serve {
            workspace,
            port,
            allow_mutations,
            webauthn_mode,
        } => {
            let cfg_dir = default_config_dir();
            ensure_private_dir(&cfg_dir)?;
            let journal_dir = cfg_dir.join("journal");
            let profile = ProjectProfile::local("cli-serve", "Workspace", &workspace, journal_dir);
            let clock = Arc::new(SystemClock);
            let actor = StudioActor::new(profile, clock.clone())?;
            let handle = StudioActorHandle::spawn(actor, &tokio::runtime::Handle::current());
            let webauthn = Arc::new(WebAuthnManager::with_clock(
                WebAuthnPolicy {
                    mode: webauthn_mode,
                    keys_path: cfg_dir.join("keys.toml"),
                    ..Default::default()
                },
                clock,
            )?);
            let srv = BridgeServer::start(
                BridgeServerConfig {
                    bind_addr: SocketAddr::from(([127, 0, 0, 1], port)),
                    allow_mutations,
                    ..Default::default()
                },
                handle.bridge_service(),
                webauthn,
            )
            .await?;
            let url = srv.base_url().to_owned();
            eprintln!("wingwalk bridge listening on {url}");
            let _ = tokio::signal::ctrl_c().await;
            srv.shutdown();
            Ok(format!("stopped bridge {url}"))
        }
        CliCommand::App(app_args) => {
            run_app(app_args)?;
            Ok("wingwalk-app exited cleanly".to_owned())
        }
        other => execute_sync_command(&other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wingwalk_core::crypto::random_hex;

    const VALID_EXT_ID: &str = "abcdefghijklmnopabcdefghijklmnop";

    #[test]
    fn parses_all_v2_subcommands_and_explicitly_rejects_hud() {
        // Legacy `hud` MUST be explicitly rejected!
        assert!(matches!(
            parse_cli_args(["hud"]),
            Err(CliError::RetiredHudSubcommand)
        ));

        assert_eq!(
            parse_cli_args(["app", "--port", "49152", "--headless", "--sim"]).unwrap(),
            CliCommand::App(AppLaunchArgs {
                bridge_port: 49152,
                headless: true,
                ..Default::default()
            })
        );
        assert_eq!(
            parse_cli_args(["init", "--workspace", "/tmp/ws", "--force"]).unwrap(),
            CliCommand::Init {
                workspace: PathBuf::from("/tmp/ws"),
                output: None,
                force: true,
            }
        );
        assert_eq!(
            parse_cli_args([
                "serve",
                "--workspace",
                "/tmp/ws",
                "--port",
                "0",
                "--allow-mutations",
                "--webauthn-mode",
                "gates-only"
            ])
            .unwrap(),
            CliCommand::Serve {
                workspace: PathBuf::from("/tmp/ws"),
                port: 0,
                allow_mutations: true,
                webauthn_mode: WebAuthnMode::GatesOnly,
            }
        );
        assert_eq!(
            parse_cli_args(["key", "status"]).unwrap(),
            CliCommand::Key {
                action: KeySubcommand::Status,
                keys_path: None,
            }
        );
        assert_eq!(
            parse_cli_args(["security", "audit", "--workspace", "/tmp/ws"]).unwrap(),
            CliCommand::Security {
                action: SecuritySubcommand::Audit,
                workspace: PathBuf::from("/tmp/ws"),
            }
        );
        assert_eq!(
            parse_cli_args([
                "nmh-install",
                "--extension-id",
                VALID_EXT_ID,
                "--binary",
                "/usr/local/bin/wingwalk-nmh",
                "--browser",
                "chrome",
                "--dry-run"
            ])
            .unwrap(),
            CliCommand::NmhInstall {
                extension_id: VALID_EXT_ID.to_owned(),
                binary_path: PathBuf::from("/usr/local/bin/wingwalk-nmh"),
                browser: NmhBrowserTarget::One(NmhBrowser::Chrome),
                home_override: None,
                dry_run: true,
            }
        );
        assert_eq!(
            parse_cli_args(["migrate", "--config-dir", "/tmp/cfg", "--dry-run"]).unwrap(),
            CliCommand::Migrate {
                config_dir: PathBuf::from("/tmp/cfg"),
                workspace: None,
                dry_run: true,
            }
        );
        assert_eq!(
            parse_cli_args(["migrate", "--workspace", "/tmp/ws", "--dry-run"]).unwrap(),
            CliCommand::Migrate {
                config_dir: default_config_dir(),
                workspace: Some(PathBuf::from("/tmp/ws")),
                dry_run: true,
            }
        );
        for sub in [
            "init",
            "serve",
            "key",
            "security",
            "nmh-install",
            "migrate",
            "clean",
        ] {
            let err = parse_cli_args([sub, "--help"]).unwrap_err();
            assert!(
                matches!(err, CliError::Usage(ref msg) if msg.contains("Usage:")),
                "`{sub} --help` must return usage text, got {err:?}"
            );
        }
        assert_eq!(
            parse_cli_args(["clean", "--workspace", "/tmp/ws", "--ttl-hours", "24"]).unwrap(),
            CliCommand::Clean {
                workspace: PathBuf::from("/tmp/ws"),
                journal_dir: default_config_dir().join("journal"),
                ttl_hours: 24,
            }
        );
    }

    #[test]
    fn executes_nmh_install_and_migrate_dry_run_without_mutating_files() {
        let dir = std::env::temp_dir().join(format!("ww-cli-test-{}", random_hex(8)));
        fs::create_dir_all(&dir).unwrap();
        let v1_cfg = dir.join("wingwalk.toml");
        fs::write(&v1_cfg, "[wingwalk]\nworkspace = \".\"\n").unwrap();

        // 1. Migrate dry-run reports candidate without mutating disk!
        let mig_cmd = parse_cli_args([
            "migrate",
            "--config-dir",
            dir.to_str().unwrap(),
            "--dry-run",
        ])
        .unwrap();
        let mig_out = execute_sync_command(&mig_cmd).unwrap();
        assert!(mig_out.contains("dry-run"));
        assert!(mig_out.contains("wingwalk.toml"));
        assert_eq!(
            fs::read_to_string(&v1_cfg).unwrap(),
            "[wingwalk]\nworkspace = \".\"\n"
        );

        // 2. nmh-install writes pinned manifest into overridden home cleanly.
        let fake_home = dir.join("home");
        fs::create_dir_all(&fake_home).unwrap();
        let nmh_cmd = parse_cli_args([
            "nmh-install",
            "--extension-id",
            VALID_EXT_ID,
            "--binary",
            "/usr/local/bin/wingwalk-nmh",
            "--browser",
            "chrome",
            "--home",
            fake_home.to_str().unwrap(),
        ])
        .unwrap();
        let nmh_out = execute_sync_command(&nmh_cmd).unwrap();
        assert!(nmh_out.contains("installed"));
        let expected_path = manifest_install_path(NmhBrowser::Chrome, &fake_home);
        assert!(expected_path.is_file());
        let json_txt = fs::read_to_string(&expected_path).unwrap();
        assert!(json_txt.contains(&format!("chrome-extension://{VALID_EXT_ID}/")));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn executes_migrate_workspace_dry_run_and_apply() {
        let dir = std::env::temp_dir().join(format!("ww-cli-ws-mig-{}", random_hex(8)));
        fs::create_dir_all(&dir).unwrap();
        let ws_toml = dir.join("wingwalk.toml");
        let v1_body =
            "[wingwalk]\nworkspace = \".\"\n[repair]\nallowed_extensions = [\"rs\", \"py\"]\n";
        fs::write(&ws_toml, v1_body).unwrap();

        // 1. Dry-run must NOT mutate `<workspace>/wingwalk.toml`.
        let dry_cmd =
            parse_cli_args(["migrate", "--workspace", dir.to_str().unwrap(), "--dry-run"]).unwrap();
        let dry_out = execute_sync_command(&dry_cmd).unwrap();
        assert!(dry_out.contains("dry-run"), "unexpected output: {dry_out}");
        assert!(dry_out.contains("wingwalk.toml"));
        assert_eq!(fs::read_to_string(&ws_toml).unwrap(), v1_body);

        // 2. Non-dry-run migrates `<workspace>/wingwalk.toml` in place and preserves v1 backup.
        let apply_cmd = parse_cli_args(["migrate", "--workspace", dir.to_str().unwrap()]).unwrap();
        let apply_out = execute_sync_command(&apply_cmd).unwrap();
        assert!(apply_out.contains("migrated workspace config"));
        let migrated = fs::read_to_string(&ws_toml).unwrap();
        assert!(migrated.contains("schema_version = 2"));
        assert!(migrated.contains("auto_test_in_worktree = false"));
        assert!(migrated.contains("\"py\""));
        assert_eq!(
            fs::read_to_string(dir.join(".wingwalk.toml.v1.bak")).unwrap(),
            v1_body
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
