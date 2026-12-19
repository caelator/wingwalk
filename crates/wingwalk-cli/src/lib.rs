#![forbid(unsafe_code)]

//! Typed CLI parser & command executor for `wingwalk` (`L4`).
//!
//! Supported subcommands: `app`, `init`, `serve`, `key`, `security`, `nmh-install`, `migrate`, `clean`, `reconcile-deploy`.
//! Legacy `hud` subcommand is explicitly retired and rejected.

use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;
use wingwalk_app::{AppLaunchArgs, LauncherError, run_app};
use wingwalk_auth::{load_keys, verify_git_signed_head};
use wingwalk_core::SystemClock;
use wingwalk_core::config::{
    CONFIG_SCHEMA_VERSION, MAX_TRUSTED_CONFIG_BYTES, WebAuthnMode, WingwalkConfig, detect_stack,
    stack_defaults,
};
use wingwalk_core::crypto::random_hex;
use wingwalk_core::migrate::{migrate_v1_config_dir, migrate_v1_wingwalk_toml};
use wingwalk_nmh::{NmhBrowser, generate_nmh_manifest, manifest_install_path};
use wingwalk_repair::{
    DEFAULT_BACKUP_TTL_MS, SystemProcessLiveness, audit_repo_for_github_push,
    gc_orphaned_worktrees_and_backups,
};
use wingwalk_sandbox::write_private_file;
use wingwalk_studio::CouncilRunMode;

/// CLI parsing & execution errors.
#[derive(Debug, Error)]
pub enum CliError {
    #[error("{0}")]
    Help(String),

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
        council_mode: CouncilRunMode,
        print_bootstrap_token: bool,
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
        config_dir_explicit: bool,
        workspace: Option<PathBuf>,
        dry_run: bool,
    },
    ReconcileDeploy {
        workspace: PathBuf,
        journal_dir: PathBuf,
        operation_id: String,
        evidence: PathBuf,
        artifact: PathBuf,
    },
    Clean {
        workspace: PathBuf,
        journal_dir: PathBuf,
        ttl_hours: u64,
        purge_legacy_media: bool,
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
        "-h" | "--help" | "help" => Err(CliError::Help(usage_text())),
        "app" => parse_app(rest),
        "init" => parse_init(rest),
        "serve" => parse_serve(rest),
        "key" => parse_key(rest),
        "security" => parse_security(rest),
        "nmh-install" => parse_nmh_install(rest),
        "migrate" => parse_migrate(rest),
        "clean" => parse_clean(rest),
        "reconcile-deploy" => parse_reconcile_deploy(rest),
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
       reconcile-deploy  Retire one unresolved offline command with local evidence\n\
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
        LauncherError::Help(msg) => CliError::Help(msg),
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
                return Err(CliError::Help(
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
    let mut council_mode = CouncilRunMode::Sim;
    let mut print_bootstrap_token = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                return Err(CliError::Help(
                    "Usage: wingwalk serve [--workspace <dir>] [--port <u16>] [--sim|--live] [--allow-mutations] [--webauthn-mode strict|gates-only|off] [--print-bootstrap-token]".into(),
                ));
            }
            "--workspace" => workspace = PathBuf::from(next_val(args, &mut i, "--workspace")?),
            "--port" => {
                let raw = next_val(args, &mut i, "--port")?;
                port = raw
                    .parse::<u16>()
                    .map_err(|_| CliError::Usage(format!("invalid --port `{raw}`")))?;
            }
            "--sim" => council_mode = CouncilRunMode::Sim,
            "--live" => council_mode = CouncilRunMode::Live,
            "--print-bootstrap-token" => print_bootstrap_token = true,
            "--allow-mutations" => allow_mutations = true,
            "--webauthn-mode" => {
                let raw = next_val(args, &mut i, "--webauthn-mode")?;
                webauthn_mode = match raw.to_ascii_lowercase().as_str() {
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
        council_mode,
        print_bootstrap_token,
    })
}

fn parse_key(args: &[String]) -> Result<CliCommand> {
    let Some(first) = args.first().map(String::as_str) else {
        return Err(CliError::Usage(
            "Usage: wingwalk key <list|status> [--keys-path <file>]".into(),
        ));
    };
    if matches!(first, "-h" | "--help") {
        return Err(CliError::Help(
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
                return Err(CliError::Help(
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
        return Err(CliError::Help(
            "Usage: wingwalk security <audit|verify-head> [--workspace <dir>] [--allowed-signers <file>]".into(),
        ));
    }
    let mut workspace = PathBuf::from(".");
    let mut allowed_signers = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                return Err(CliError::Help(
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
                return Err(CliError::Help(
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
    let mut config_dir_explicit = false;
    let mut workspace = None;
    let mut dry_run = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                return Err(CliError::Help(
                    "Usage: wingwalk migrate [--config-dir <dir>] [--workspace <dir>] [--dry-run]"
                        .into(),
                ));
            }
            "--config-dir" => {
                config_dir = PathBuf::from(next_val(args, &mut i, "--config-dir")?);
                config_dir_explicit = true;
            }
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
        config_dir_explicit,
        workspace,
        dry_run,
    })
}

fn parse_reconcile_deploy(args: &[String]) -> Result<CliCommand> {
    const USAGE: &str = "Usage: wingwalk reconcile-deploy --workspace <dir> --operation-id <id> --evidence <review.json> --artifact <file> [--journal-dir <dir>]\nPermanently retires an unresolved offline operation. See docs/reconcile-deploy.md.";
    let mut flags = std::collections::BTreeMap::new();
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        match flag {
            "-h" | "--help" => return Err(CliError::Help(USAGE.into())),
            "--workspace" | "--journal-dir" | "--operation-id" | "--evidence" | "--artifact" => {}
            _ => return Err(CliError::Usage(USAGE.into())),
        }
        let value = next_val(args, &mut i, flag)?;
        if value.is_empty() || value.starts_with("--") || flags.insert(flag, value).is_some() {
            return Err(CliError::Usage(USAGE.into()));
        }
        i += 1;
    }
    let required = |name: &str| {
        flags
            .get(name)
            .copied()
            .ok_or_else(|| CliError::Usage(USAGE.into()))
    };
    Ok(CliCommand::ReconcileDeploy {
        workspace: PathBuf::from(required("--workspace")?),
        journal_dir: flags
            .get("--journal-dir")
            .map(PathBuf::from)
            .unwrap_or_else(|| default_config_dir().join("journal")),
        operation_id: required("--operation-id")?.to_owned(),
        evidence: PathBuf::from(required("--evidence")?),
        artifact: PathBuf::from(required("--artifact")?),
    })
}

fn parse_clean(args: &[String]) -> Result<CliCommand> {
    let mut workspace = PathBuf::from(".");
    let mut journal_dir = default_config_dir().join("journal");
    let mut ttl_hours = DEFAULT_BACKUP_TTL_MS / (3600 * 1000);
    let mut purge_legacy_media = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                return Err(CliError::Help(
                    "Usage: wingwalk clean [--workspace <dir>] [--journal-dir <dir>] [--ttl-hours <u64>] [--purge-legacy-media]\nThe optional purge removes expired legacy images and speech from the entire journal, with a 24-hour minimum age.".into(),
                ));
            }
            "--workspace" => workspace = PathBuf::from(next_val(args, &mut i, "--workspace")?),
            "--journal-dir" => {
                journal_dir = PathBuf::from(next_val(args, &mut i, "--journal-dir")?)
            }
            "--purge-legacy-media" => purge_legacy_media = true,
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
        purge_legacy_media,
    })
}

fn default_config_dir() -> PathBuf {
    wingwalk_sandbox::home_dir()
        .map(|h| h.join(".config").join("wingwalk"))
        .unwrap_or_else(|| PathBuf::from(".wingwalk"))
}

fn write_private_file_atomic(dest: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        if let Ok(pmeta) = fs::symlink_metadata(parent)
            && (pmeta.file_type().is_symlink() || !pmeta.is_dir())
        {
            return Err(CliError::Usage(format!(
                "refusing to write under symlinked or non-directory parent: {}",
                parent.display()
            )));
        }
        fs::create_dir_all(parent)?;
    }
    match fs::symlink_metadata(dest) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(CliError::Usage(format!(
                    "refusing to overwrite symlink or non-regular file: {}",
                    dest.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("wingwalk");
    let tmp = parent.join(format!(".{file_name}.tmp-{}", random_hex(6)));
    write_private_file(&tmp, bytes)?;
    if let Err(e) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

fn read_bounded_workspace_toml(path: &Path) -> Result<String> {
    use std::io::Read;

    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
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

        opts.custom_flags(O_NOFOLLOW);
    }

    let file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(CliError::Usage(format!(
            "refusing to migrate non-regular or symlinked config: {}",
            path.display()
        )));
    }
    let mut bytes = Vec::new();
    file.take(MAX_TRUSTED_CONFIG_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_TRUSTED_CONFIG_BYTES {
        return Err(CliError::Usage(format!(
            "config file exceeds {MAX_TRUSTED_CONFIG_BYTES} byte limit: {}",
            path.display()
        )));
    }
    String::from_utf8(bytes).map_err(|e| {
        CliError::Usage(format!(
            "workspace config is not valid UTF-8 ({}): {e}",
            path.display()
        ))
    })
}

fn format_warnings(warnings: &[String]) -> String {
    if warnings.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    for w in warnings {
        out.push_str("\n  warning: ");
        out.push_str(w);
    }
    out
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
            if fs::symlink_metadata(&dest).is_ok() && !force {
                return Err(CliError::Usage(format!(
                    "refusing to overwrite existing {} (pass --force)",
                    dest.display()
                )));
            }
            let rendered = toml::to_string_pretty(&cfg)?;
            write_private_file_atomic(&dest, rendered.as_bytes())?;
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
                    let mut reasons = vec![format!(
                        "dirty_files={}, findings={}",
                        audit.dirty_files.len(),
                        audit.findings.len()
                    )];
                    reasons.extend(audit.findings);
                    return Err(CliError::AuditFailed(reasons.join("; ")));
                }
                Ok(format!(
                    "clean-room audit PASS (branch={}, dirty_files={})",
                    audit.branch,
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
                    write_private_file_atomic(&dest, rendered.as_bytes())?;
                }
                installed.push(dest.display().to_string());
            }
            let mode = if *dry_run { "dry-run" } else { "installed" };
            Ok(format!("nmh-install ({mode}): {}", installed.join(", ")))
        }
        CliCommand::Migrate {
            config_dir,
            config_dir_explicit,
            workspace,
            dry_run,
        } => {
            let mut sections = Vec::new();
            if let Some(ws) = workspace {
                let toml_path = ws.join("wingwalk.toml");
                match fs::symlink_metadata(&toml_path) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() || !meta.is_file() {
                            return Err(CliError::Usage(format!(
                                "refusing to migrate non-regular or symlinked config: {}",
                                toml_path.display()
                            )));
                        }
                        let raw = read_bounded_workspace_toml(&toml_path)?;
                        let (migrated, warnings) = migrate_v1_wingwalk_toml(&raw)?;
                        WingwalkConfig::from_toml_str(&migrated)?;
                        let warn_text = format_warnings(&warnings);
                        if migrated == raw {
                            sections.push(format!(
                                "migrate ({}): {} is already up to date (warnings={}){warn_text}",
                                if *dry_run { "dry-run" } else { "workspace" },
                                toml_path.display(),
                                warnings.len()
                            ));
                        } else if *dry_run {
                            sections.push(format!(
                                "migrate dry-run ({}): would migrate {} (warnings={}){warn_text}",
                                ws.display(),
                                toml_path.display(),
                                warnings.len()
                            ));
                        } else {
                            let backup_path = ws.join(".wingwalk.toml.v1.bak");
                            if fs::symlink_metadata(&backup_path).is_err() {
                                write_private_file(&backup_path, raw.as_bytes())?;
                            }
                            write_private_file_atomic(&toml_path, migrated.as_bytes())?;
                            sections.push(format!(
                                "migrated workspace config {} (warnings={}){warn_text}",
                                toml_path.display(),
                                warnings.len()
                            ));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        sections.push(format!(
                            "migrate ({}): no wingwalk.toml found in {}",
                            if *dry_run { "dry-run" } else { "workspace" },
                            ws.display()
                        ));
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            if workspace.is_none() || *config_dir_explicit {
                if *dry_run {
                    let report = wingwalk_core::migrate::preview_v1_config_dir(config_dir)?;
                    let paths = |items: &[PathBuf]| {
                        items
                            .iter()
                            .map(|p| p.display().to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    };
                    sections.push(format!(
                        "migrate dry-run ({}): would inspect [{}], tag {} legacy keys, remove [{}]{}",
                        config_dir.display(), paths(&report.migrated_files), report.tagged_legacy_keys,
                        paths(&report.removed_stale_artifacts), format_warnings(&report.warnings)
                    ));
                } else {
                    let report = migrate_v1_config_dir(config_dir)?;
                    let warn_text = format_warnings(&report.warnings);
                    sections.push(format!(
                        "migrated files={} removed_stale_artifacts={} warnings={}{warn_text}",
                        report.migrated_files.len(),
                        report.removed_stale_artifacts.len(),
                        report.warnings.len()
                    ));
                }
            }
            Ok(sections.join("\n"))
        }
        CliCommand::ReconcileDeploy {
            workspace,
            journal_dir,
            operation_id,
            evidence,
            artifact,
        } => Ok(wingwalk_studio::reconcile_deployment(
            journal_dir,
            workspace,
            operation_id,
            evidence,
            artifact,
        )?),
        CliCommand::Clean {
            workspace,
            journal_dir,
            ttl_hours,
            purge_legacy_media,
        } => {
            let ttl_ms = ttl_hours.saturating_mul(3600).saturating_mul(1000);
            let _evidence = wingwalk_studio::preserve_job_backups(journal_dir)?;
            let report = gc_orphaned_worktrees_and_backups(
                workspace,
                journal_dir,
                ttl_ms,
                &SystemClock,
                &SystemProcessLiveness,
            )?;
            let sandboxes =
                wingwalk_sandbox::EphemeralSandbox::prune_orphans(&[workspace, journal_dir])?;
            let legacy_media = if *purge_legacy_media {
                wingwalk_repair::gc::purge_legacy_media(journal_dir, ttl_ms, &SystemClock)?
            } else {
                0
            };
            Ok(format!(
                "cleaned worktrees={} backups={} sandboxes={sandboxes} legacy_media={legacy_media} (kept live worktrees={}, active backups={})",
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
        CliCommand::Serve {
            workspace,
            port,
            allow_mutations,
            webauthn_mode,
            council_mode,
            print_bootstrap_token,
        } => {
            wingwalk_app::run_launcher(
                AppLaunchArgs {
                    workspace: workspace.clone(),
                    bridge_port: *port,
                    allow_mutations: *allow_mutations,
                    council_mode: *council_mode,
                    webauthn_mode: *webauthn_mode,
                    headless: true,
                    ..Default::default()
                },
                *print_bootstrap_token,
            )?;
            Ok("stopped bridge".into())
        }
    }
}

/// Async callers must start and drop the launcher's runtime on a blocking thread.
pub async fn execute_async_command(cmd: CliCommand) -> Result<String> {
    tokio::task::spawn_blocking(move || execute_sync_command(&cmd))
        .await
        .map_err(|err| CliError::Usage(format!("command failed: {err}")))?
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
                "--live",
                "--print-bootstrap-token",
                "--allow-mutations",
                "--webauthn-mode",
                "GATES-ONLY"
            ])
            .unwrap(),
            CliCommand::Serve {
                workspace: PathBuf::from("/tmp/ws"),
                port: 0,
                allow_mutations: true,
                webauthn_mode: WebAuthnMode::GatesOnly,
                council_mode: CouncilRunMode::Live,
                print_bootstrap_token: true,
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
                config_dir_explicit: true,
                workspace: None,
                dry_run: true,
            }
        );
        assert_eq!(
            parse_cli_args(["migrate", "--workspace", "/tmp/ws", "--dry-run"]).unwrap(),
            CliCommand::Migrate {
                config_dir: default_config_dir(),
                config_dir_explicit: false,
                workspace: Some(PathBuf::from("/tmp/ws")),
                dry_run: true,
            }
        );
        assert!(matches!(
            parse_cli_args(["--help"]),
            Err(CliError::Help(ref msg)) if msg.contains("Usage:")
        ));
        for sub in [
            "app",
            "init",
            "serve",
            "key",
            "security",
            "nmh-install",
            "migrate",
            "reconcile-deploy",
            "clean",
        ] {
            let err = parse_cli_args([sub, "--help"]).unwrap_err();
            assert!(
                matches!(err, CliError::Help(ref msg) if msg.contains("Usage:")),
                "`{sub} --help` must return CliError::Help (stdout, exit 0), got {err:?}"
            );
        }
        let review = [
            "reconcile-deploy",
            "--workspace",
            "/tmp/ws",
            "--operation-id",
            "operation-unknown",
            "--evidence",
            "review.json",
            "--artifact",
            "log",
        ];
        assert!(parse_cli_args(&review[..7]).is_err());
        assert_eq!(
            parse_cli_args(review).unwrap(),
            CliCommand::ReconcileDeploy {
                workspace: PathBuf::from("/tmp/ws"),
                journal_dir: default_config_dir().join("journal"),
                operation_id: "operation-unknown".into(),
                evidence: "review.json".into(),
                artifact: "log".into(),
            }
        );
        assert_eq!(
            parse_cli_args(["clean", "--workspace", "/tmp/ws", "--ttl-hours", "24"]).unwrap(),
            CliCommand::Clean {
                workspace: PathBuf::from("/tmp/ws"),
                journal_dir: default_config_dir().join("journal"),
                ttl_hours: 24,
                purge_legacy_media: false,
            }
        );
        assert!(matches!(
            parse_cli_args(["clean", "--purge-legacy-media"]),
            Ok(CliCommand::Clean {
                purge_legacy_media: true,
                ..
            })
        ));
    }

    #[test]
    fn executes_nmh_install_and_migrate_dry_run_without_mutating_files() {
        let dir = std::env::temp_dir().join(format!("ww-cli-test-{}", random_hex(8)));
        fs::create_dir_all(&dir).unwrap();
        let v1_cfg = dir.join("wingwalk.toml");
        let v1_body = "[wingwalk]\nworkspace = \".\"\n";
        fs::write(&v1_cfg, v1_body).unwrap();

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

        // 3. When BOTH --workspace and --config-dir are specified, BOTH migrate cleanly!
        let cfg_dir = dir.join("cfg");
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::write(cfg_dir.join("wingwalk.toml"), v1_body).unwrap();
        let both_cmd = parse_cli_args([
            "migrate",
            "--workspace",
            dir.to_str().unwrap(),
            "--config-dir",
            cfg_dir.to_str().unwrap(),
            "--dry-run",
        ])
        .unwrap();
        let both_out = execute_sync_command(&both_cmd).unwrap();
        assert!(both_out.contains("would migrate"));
        assert!(both_out.contains("would inspect"));

        // 4. `init --force` refuses symlink destinations (fail-closed).
        #[cfg(unix)]
        {
            let target = dir.join("real-target.toml");
            fs::write(&target, "# keep\n").unwrap();
            let link = dir.join("link.toml");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let init_cmd = parse_cli_args([
                "init",
                "--workspace",
                dir.to_str().unwrap(),
                "--output",
                link.to_str().unwrap(),
                "--force",
            ])
            .unwrap();
            assert!(execute_sync_command(&init_cmd).is_err());
            assert_eq!(fs::read_to_string(&target).unwrap(), "# keep\n");
        }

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

        // 3. When BOTH --workspace and --config-dir are specified, BOTH migrate cleanly!
        let cfg_dir = dir.join("cfg");
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::write(cfg_dir.join("wingwalk.toml"), v1_body).unwrap();
        let both_cmd = parse_cli_args([
            "migrate",
            "--workspace",
            dir.to_str().unwrap(),
            "--config-dir",
            cfg_dir.to_str().unwrap(),
            "--dry-run",
        ])
        .unwrap();
        let both_out = execute_sync_command(&both_cmd).unwrap();
        assert!(both_out.contains("already up to date"));
        assert!(both_out.contains("would inspect"));

        // 4. `init --force` refuses symlink destinations (fail-closed).
        #[cfg(unix)]
        {
            let target = dir.join("real-target.toml");
            fs::write(&target, "# keep\n").unwrap();
            let link = dir.join("link.toml");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let init_cmd = parse_cli_args([
                "init",
                "--workspace",
                dir.to_str().unwrap(),
                "--output",
                link.to_str().unwrap(),
                "--force",
            ])
            .unwrap();
            assert!(execute_sync_command(&init_cmd).is_err());
            assert_eq!(fs::read_to_string(&target).unwrap(), "# keep\n");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn migrate_workspace_is_noop_for_v2_and_rejects_oversized_or_invalid_toml() {
        let dir = std::env::temp_dir().join(format!("ww-cli-ws-mig-v2-{}", random_hex(8)));
        fs::create_dir_all(&dir).unwrap();
        let ws_toml = dir.join("wingwalk.toml");
        let v2_body = "schema_version = 2\n";
        fs::write(&ws_toml, v2_body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&ws_toml, fs::Permissions::from_mode(0o644)).unwrap();
        }

        let dry_cmd =
            parse_cli_args(["migrate", "--workspace", dir.to_str().unwrap(), "--dry-run"]).unwrap();
        let dry_out = execute_sync_command(&dry_cmd).unwrap();
        assert!(
            dry_out.contains("already up to date"),
            "unexpected dry-run output: {dry_out}"
        );
        assert!(!dir.join(".wingwalk.toml.v1.bak").exists());

        let apply_cmd = parse_cli_args(["migrate", "--workspace", dir.to_str().unwrap()]).unwrap();
        let apply_out = execute_sync_command(&apply_cmd).unwrap();
        assert!(
            apply_out.contains("already up to date"),
            "unexpected apply output: {apply_out}"
        );
        assert!(!dir.join(".wingwalk.toml.v1.bak").exists());
        assert_eq!(fs::read_to_string(&ws_toml).unwrap(), v2_body);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&ws_toml).unwrap().permissions().mode() & 0o777,
                0o644
            );
        }

        // Invalid migrated TOML fails validation before creating backup or rewriting file.
        let bad_dir = dir.join("bad-v1");
        fs::create_dir_all(&bad_dir).unwrap();
        let bad_toml = bad_dir.join("wingwalk.toml");
        let bad_body = "[[streamed_targets]]\nframe_url = \"http://169.254.169.254/latest\"\n";
        fs::write(&bad_toml, bad_body).unwrap();
        let bad_apply =
            parse_cli_args(["migrate", "--workspace", bad_dir.to_str().unwrap()]).unwrap();
        assert!(execute_sync_command(&bad_apply).is_err());
        assert!(!bad_dir.join(".wingwalk.toml.v1.bak").exists());
        assert_eq!(fs::read_to_string(&bad_toml).unwrap(), bad_body);

        // Oversized config file is rejected in both dry-run and apply modes.
        let big_dir = dir.join("oversized");
        fs::create_dir_all(&big_dir).unwrap();
        fs::write(
            big_dir.join("wingwalk.toml"),
            vec![b'#'; MAX_TRUSTED_CONFIG_BYTES + 16],
        )
        .unwrap();
        let big_dry = parse_cli_args([
            "migrate",
            "--workspace",
            big_dir.to_str().unwrap(),
            "--dry-run",
        ])
        .unwrap();
        assert!(execute_sync_command(&big_dry).is_err());
        let big_apply =
            parse_cli_args(["migrate", "--workspace", big_dir.to_str().unwrap()]).unwrap();
        assert!(execute_sync_command(&big_apply).is_err());
        assert!(!big_dir.join(".wingwalk.toml.v1.bak").exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
