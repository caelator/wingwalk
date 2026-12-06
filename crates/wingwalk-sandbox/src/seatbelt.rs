#![forbid(unsafe_code)]

use crate::bwrap::{build_bwrap_args, build_verify_bwrap_args};
use crate::context::{
    AdapterSandboxExtra, OsSandboxMode, SandboxContext, scrubbed_build_command,
    scrubbed_command_with_home, validate_sandbox_path,
};
use crate::error::{Result, SandboxError};
use crate::fs_private::ensure_private_dir;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use tokio::process::Command;

const DEPLOY_CLI_DENY_PRIMARY: &str = "(deny process-exec (regex #\"/(fly|flyctl|gh)$\"))";
const DEPLOY_CLI_DENY_SECONDARY: &str = "(deny process-exec (regex #\"/(wrangler|vercel|netlify|kubectl|helm|terraform|aws|gcloud|az|ssh|scp|sftp|rsync)$\"))";

/// Sensitive user-home credential subpaths denied for both read and write inside OS sandboxes.
pub const SECRET_SUBPATHS: &[&str] = &[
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

/// Resolves symlinks along existing prefixes of `path` so SBPL rules match canonical kernel paths
/// (e.g. `/var/...` -> `/private/var/...` on macOS).
#[must_use]
pub fn resolve_sbpl_path(path: &Path) -> PathBuf {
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

fn push_default_deny_base(rules: &mut Vec<String>) {
    rules.extend([
        "(version 1)".to_owned(),
        "(deny default)".to_owned(),
        "(allow process-fork)".to_owned(),
        "(allow process-exec*)".to_owned(),
        "(allow process-info* (target same-sandbox))".to_owned(),
        "(allow signal (target self))".to_owned(),
        "(allow signal (target same-sandbox))".to_owned(),
        "(allow sysctl-read)".to_owned(),
        "(allow mach-lookup)".to_owned(),
        "(allow ipc-posix-shm-read-data)".to_owned(),
        "(allow file-ioctl)".to_owned(),
        "(allow file-read-metadata)".to_owned(),
        "(allow file-map-executable)".to_owned(),
        "(allow file-read* \
            (literal \"/\") \
            (subpath \"/System\") \
            (subpath \"/usr\") \
            (subpath \"/bin\") \
            (subpath \"/sbin\") \
            (subpath \"/Library\") \
            (subpath \"/opt/homebrew\") \
            (subpath \"/private/var/db\") \
            (subpath \"/private/etc\") \
            (subpath \"/etc\") \
            (subpath \"/dev\"))"
            .to_owned(),
        "(allow file-write* \
            (literal \"/dev/null\") \
            (literal \"/dev/zero\") \
            (literal \"/dev/tty\") \
            (literal \"/dev/dtracehelper\"))"
            .to_owned(),
    ]);
}

/// Builds a **default-deny** macOS Seatbelt (`sandbox-exec -p`) profile for AI CLI subprocesses.
///
/// Key invariants:
/// - Starts from `(deny default)` with explicit minimal system/runtime read allowlists.
/// - Emits workspace `(allow file-read* ...)` and `(allow file-write* ...)` BEFORE case-insensitive
///   denies so Seatbelt's **last-match-wins** evaluation enforces `.env*`, `.git/config`,
///   `.git/hooks`, `Cargo.toml`, `build.rs`, `package.json`, `wingwalk.toml`, and `SECRET_SUBPATHS`.
/// - When `ctx.egress_proxy_port` is configured (and `!extra.disable_network`), restricts outbound
///   TCP strictly to `localhost:<egress_proxy_port>`, blocking all direct internet and bridge SSRF.
#[must_use]
pub fn build_seatbelt_profile(
    ctx: &SandboxContext,
    mode: &OsSandboxMode<'_>,
    extra: &AdapterSandboxExtra<'_>,
) -> String {
    let resolved_home = ctx.real_home.as_deref().map(resolve_sbpl_path);
    let mut rules = Vec::with_capacity(64);
    push_default_deny_base(&mut rules);

    // 1. Network policy (default-deny):
    if !extra.disable_network {
        if let Some(proxy_port) = ctx.egress_proxy_port {
            rules.push(format!(
                "(allow network-outbound (remote tcp \"localhost:{proxy_port}\"))"
            ));
        } else {
            rules.push("(allow network-outbound)".to_owned());
            for &port in &ctx.blocked_bridge_ports {
                if port > 0 {
                    rules.push(format!(
                        "(deny network-outbound (remote tcp \"localhost:{port}\"))"
                    ));
                }
            }
        }
    }

    // 2. Scoped user-home runtime reads (never broad $HOME read under default-deny).
    let push_adapter_home_allows =
        |rules: &mut Vec<String>, home: &Path, adapter_config_dir: Option<&str>| {
            for exec_rel in [".local/bin", ".cargo/bin", ".rustup"] {
                let p = resolve_sbpl_path(&home.join(exec_rel));
                rules.push(format!(
                    "(allow file-read* (subpath \"{}\"))",
                    escape_sbpl_str(&p)
                ));
            }
            if let Some(cfg_rel) = adapter_config_dir {
                let clean_rel = cfg_rel.trim_start_matches('/');
                let cfg_path = resolve_sbpl_path(&home.join(clean_rel));
                rules.push(format!(
                    "(allow file-read* (subpath \"{}\"))",
                    escape_sbpl_str(&cfg_path)
                ));
            }
            for f in extra.extra_read_files {
                let rf = resolve_sbpl_path(f);
                rules.push(format!(
                    "(allow file-read* (literal \"{}\"))",
                    escape_sbpl_str(&rf)
                ));
            }
            if extra.allow_keychain_read {
                let kc_dir = resolve_sbpl_path(&home.join("Library/Keychains"));
                rules.push(format!(
                    "(allow file-read* (subpath \"{}\"))",
                    escape_sbpl_str(&kc_dir)
                ));
            }
        };

    // 3. Mode-specific workspace and sandbox allows (MUST precede final sensitive denies).
    let is_workspace_write = matches!(mode, OsSandboxMode::WorkspaceWrite { .. });
    match mode {
        OsSandboxMode::ReadOnly {
            sandbox_dir,
            extra_read_dirs,
            adapter_config_dir,
        } => {
            let resolved_sb = resolve_sbpl_path(sandbox_dir);
            if let Some(ref home) = resolved_home {
                push_adapter_home_allows(&mut rules, home, *adapter_config_dir);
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
            rules.push(format!(
                "(allow file-write* (subpath \"{}\"))",
                escape_sbpl_str(&resolved_sb)
            ));
            for wdir in extra.extra_write_dirs {
                let resolved_w = resolve_sbpl_path(wdir);
                rules.push(format!(
                    "(allow file-write* (subpath \"{}\"))",
                    escape_sbpl_str(&resolved_w)
                ));
            }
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
                push_adapter_home_allows(&mut rules, home, *adapter_config_dir);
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
            rules.push(format!(
                "(allow file-write* (subpath \"{}\") (subpath \"{}\"))",
                escape_sbpl_str(&resolved_ws),
                escape_sbpl_str(&resolved_sb)
            ));
            for wdir in extra.extra_write_dirs {
                let resolved_w = resolve_sbpl_path(wdir);
                rules.push(format!(
                    "(allow file-write* (subpath \"{}\"))",
                    escape_sbpl_str(&resolved_w)
                ));
            }
        }
    }

    // 4. LAST-MATCH-WINS sensitive denies (emitted AFTER all workspace/sandbox allows).
    rules.push(DEPLOY_CLI_DENY_PRIMARY.to_owned());
    rules.push(DEPLOY_CLI_DENY_SECONDARY.to_owned());
    rules.push("(deny file-read* (regex #\"(^|/)\\.[Ee][Nn][Vv]($|\\.)\"))".to_owned());
    rules.push(
        "(deny file-read* (regex #\"(^|/)\\.[Gg][Ii][Tt]/([Cc][Oo][Nn][Ff][Ii][Gg]|[Hh][Oo][Oo][Kk][Ss](/|$))\"))"
            .to_owned(),
    );

    if is_workspace_write {
        rules.push("(deny file-write* (regex #\"/[Bb][Uu][Ii][Ll][Dd]\\.[Rr][Ss]$\"))".to_owned());
        rules.push(
            "(deny file-write* (regex #\"(^|/)(\\.[Gg][Ii][Tt]|\\.[Cc][Aa][Rr][Gg][Oo]|\\.[Gg][Ii][Tt][Hh][Uu][Bb]|\\.[Hh][Uu][Ss][Kk][Yy])(/|$)\"))"
                .to_owned(),
        );
        rules.push(
            "(deny file-write* (regex #\"(^|/)([Cc][Aa][Rr][Gg][Oo]\\.[Tt][Oo][Mm][Ll]|[Cc][Aa][Rr][Gg][Oo]\\.[Ll][Oo][Cc][Kk]|[Pp][Aa][Cc][Kk][Aa][Gg][Ee]\\.[Jj][Ss][Oo][Nn]|[Pp][Aa][Cc][Kk][Aa][Gg][Ee]-[Ll][Oo][Cc][Kk]\\.[Jj][Ss][Oo][Nn]|[Pp][Nn][Pp][Mm]-[Ll][Oo][Cc][Kk]\\.[Yy][Aa][Mm][Ll]|[Yy][Aa][Rr][Nn]\\.[Ll][Oo][Cc][Kk]|[Pp][Yy][Pp][Rr][Oo][Jj][Ee][Cc][Tt]\\.[Tt][Oo][Mm][Ll]|[Ss][Ee][Tt][Uu][Pp]\\.[Pp][Yy]|[Ww][Ii][Nn][Gg][Ww][Aa][Ll][Kk]\\.[Tt][Oo][Mm][Ll]|[Rr][Uu][Ss][Tt]-[Tt][Oo][Oo][Ll][Cc][Hh][Aa][Ii][Nn](\\.[Tt][Oo][Mm][Ll])?|[Mm][Aa][Kk][Ee][Ff][Ii][Ll][Ee]|[Jj][Uu][Ss][Tt][Ff][Ii][Ll][Ee]|[Dd][Oo][Cc][Kk][Ee][Rr][Ff][Ii][Ll][Ee](\\..*)?|[Ff][Ll][Yy](\\..*)?\\.[Tt][Oo][Mm][Ll]|[Dd][Oo][Cc][Kk][Ee][Rr]-[Cc][Oo][Mm][Pp][Oo][Ss][Ee].*\\.[Yy][Aa]?[Mm][Ll]|\\.[Ee][Nn][Vv](\\..*)?)$\"))"
                .to_owned(),
        );
    }

    if let Some(ref home) = resolved_home {
        for rel in SECRET_SUBPATHS {
            if extra.allow_keychain_read && *rel == "Library/Keychains" {
                continue;
            }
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

/// Builds a **default-deny** macOS Seatbelt profile for `verify_cmd` / `build_cmd` runners:
/// - Writes restricted to `workspace_root`, `sandbox_tmp`, and optional `CARGO_TARGET_DIR`.
/// - `$HOME` writes (`~/.zshrc`, `~/Library/LaunchAgents`, `~/Applications`) are denied.
/// - Outbound network is denied unless `ctx.allow_verify_network == true` (still blocking bridge ports).
#[must_use]
pub fn build_verify_seatbelt_profile(
    ctx: &SandboxContext,
    workspace_root: &Path,
    sandbox_tmp: &Path,
) -> String {
    let resolved_ws = resolve_sbpl_path(workspace_root);
    let resolved_tmp = resolve_sbpl_path(sandbox_tmp);
    let resolved_home = ctx.real_home.as_deref().map(resolve_sbpl_path);

    let mut rules = Vec::with_capacity(48);
    push_default_deny_base(&mut rules);

    if ctx.allow_verify_network {
        rules.push("(allow network-outbound)".to_owned());
        for &port in &ctx.blocked_bridge_ports {
            if port > 0 {
                rules.push(format!(
                    "(deny network-outbound (remote tcp \"localhost:{port}\"))"
                ));
            }
        }
    }

    // Toolchain read access (read-only).
    if let Some(ref home) = resolved_home {
        for rel in [".cargo", ".rustup", ".local/bin"] {
            let p = resolve_sbpl_path(&home.join(rel));
            rules.push(format!(
                "(allow file-read* (subpath \"{}\"))",
                escape_sbpl_str(&p)
            ));
        }
    }
    rules.push(format!(
        "(allow file-read* (subpath \"{}\") (subpath \"{}\"))",
        escape_sbpl_str(&resolved_ws),
        escape_sbpl_str(&resolved_tmp)
    ));
    rules.push(format!(
        "(allow file-write* (subpath \"{}\") (subpath \"{}\"))",
        escape_sbpl_str(&resolved_ws),
        escape_sbpl_str(&resolved_tmp)
    ));
    if let Some(target_dir) = std::env::var_os("CARGO_TARGET_DIR").map(PathBuf::from) {
        let rt = resolve_sbpl_path(&target_dir);
        let esc = escape_sbpl_str(&rt);
        rules.push(format!("(allow file-read* (subpath \"{esc}\"))"));
        rules.push(format!("(allow file-write* (subpath \"{esc}\"))"));
    }

    // Last-match-wins denies.
    rules.push(DEPLOY_CLI_DENY_PRIMARY.to_owned());
    rules.push(DEPLOY_CLI_DENY_SECONDARY.to_owned());
    rules.push("(deny file-read* (regex #\"(^|/)\\.[Ee][Nn][Vv]($|\\.)\"))".to_owned());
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

/// Wraps an AI CLI invocation in an OS-level sandbox (`sandbox-exec` on macOS, `bwrap` on Linux),
/// failing closed if the OS sandbox binary is missing.
pub fn confined_ai_command(
    ctx: &SandboxContext,
    bin: &Path,
    cwd: &Path,
    args: &[OsString],
    mode: &OsSandboxMode<'_>,
    extra: &AdapterSandboxExtra<'_>,
) -> Result<Command> {
    validate_sandbox_path(bin)?;
    validate_sandbox_path(cwd)?;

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

    validate_sandbox_path(sandbox_dir)?;
    for d in extra_dirs {
        validate_sandbox_path(d)?;
    }
    for f in extra.extra_read_files {
        validate_sandbox_path(f)?;
    }
    for w in extra.extra_write_dirs {
        validate_sandbox_path(w)?;
    }
    if let Some(ws) = ws_opt {
        validate_sandbox_path(ws)?;
    }

    let iso_home = sandbox_dir.join("home");
    let iso_tmp = sandbox_dir.join("tmp");
    ensure_private_dir(&iso_home)?;
    ensure_private_dir(&iso_home.join(".config"))?;
    ensure_private_dir(&iso_tmp)?;

    #[cfg(target_os = "macos")]
    {
        let sandbox_exec = Path::new("/usr/bin/sandbox-exec");
        if !sandbox_exec.is_file() {
            return Err(SandboxError::PolicyViolation(
                "OS sandbox (/usr/bin/sandbox-exec) unavailable on macOS".into(),
            ));
        }
        let profile = build_seatbelt_profile(ctx, mode, extra);
        let mut cmd = if !extra.force_isolated_home
            && adapter_cfg.is_some()
            && let Some(ref rh) = ctx.real_home
        {
            let mut c = scrubbed_command_with_home(
                sandbox_exec,
                cwd,
                rh,
                &iso_tmp,
                ctx.real_home.as_deref(),
            )?;
            c.env("XDG_CONFIG_HOME", iso_home.join(".config"));
            c
        } else {
            scrubbed_command_with_home(
                sandbox_exec,
                cwd,
                &iso_home,
                &iso_tmp,
                ctx.real_home.as_deref(),
            )?
        };
        for (k, v) in extra.env_overrides {
            cmd.env(k, v);
        }
        cmd.arg("-p").arg(profile).arg("--").arg(bin).args(args);
        let _ = build_bwrap_args;
        Ok(cmd)
    }

    #[cfg(target_os = "linux")]
    {
        let bwrap = Path::new("bwrap");
        let has_bwrap = std::env::var_os("PATH")
            .map(|p| std::env::split_paths(&p).any(|dir| dir.join("bwrap").is_file()))
            .unwrap_or(false);
        if !has_bwrap {
            return Err(SandboxError::PolicyViolation(
                "OS sandbox (bwrap) unavailable on Linux".into(),
            ));
        }
        let bwrap_args = build_bwrap_args(ctx, mode, extra, bin, args);
        let mut cmd =
            scrubbed_command_with_home(bwrap, cwd, &iso_home, &iso_tmp, ctx.real_home.as_deref())?;
        for (k, v) in extra.env_overrides {
            cmd.env(k, v);
        }
        cmd.args(bwrap_args);
        let _ = adapter_cfg;
        Ok(cmd)
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (
            bin,
            args,
            adapter_cfg,
            ws_opt,
            extra_dirs,
            ctx,
            extra,
            build_bwrap_args,
        );
        Err(SandboxError::PolicyViolation(
            "OS sandbox unavailable on this platform".into(),
        ))
    }
}

/// Wraps a `verify_cmd` / `build_cmd` invocation in fail-closed OS confinement (`sandbox-exec` on
/// macOS, `bwrap --unshare-net` on Linux).
pub fn confined_build_command(
    ctx: &SandboxContext,
    bin: &Path,
    workspace_root: &Path,
    sandbox_dir: &Path,
    args: &[OsString],
) -> Result<Command> {
    validate_sandbox_path(bin)?;
    validate_sandbox_path(workspace_root)?;
    validate_sandbox_path(sandbox_dir)?;

    let iso_home = sandbox_dir.join("home");
    let iso_tmp = sandbox_dir.join("tmp");
    ensure_private_dir(&iso_home)?;
    ensure_private_dir(&iso_tmp)?;

    #[cfg(target_os = "macos")]
    {
        let sandbox_exec = Path::new("/usr/bin/sandbox-exec");
        if !sandbox_exec.is_file() {
            return Err(SandboxError::PolicyViolation(
                "OS sandbox (/usr/bin/sandbox-exec) unavailable on macOS".into(),
            ));
        }
        let profile = build_verify_seatbelt_profile(ctx, workspace_root, &iso_tmp);
        let mut cmd = scrubbed_build_command(
            sandbox_exec,
            workspace_root,
            &iso_home,
            &iso_tmp,
            ctx.real_home.as_deref(),
        )?;
        cmd.arg("-p").arg(profile).arg("--").arg(bin).args(args);
        let _ = build_verify_bwrap_args;
        Ok(cmd)
    }

    #[cfg(target_os = "linux")]
    {
        let bwrap = Path::new("bwrap");
        let has_bwrap = std::env::var_os("PATH")
            .map(|p| std::env::split_paths(&p).any(|dir| dir.join("bwrap").is_file()))
            .unwrap_or(false);
        if !has_bwrap {
            return Err(SandboxError::PolicyViolation(
                "OS sandbox (bwrap) unavailable on Linux".into(),
            ));
        }
        let bwrap_args = build_verify_bwrap_args(ctx, workspace_root, sandbox_dir, bin, args);
        let mut cmd = scrubbed_build_command(
            bwrap,
            workspace_root,
            &iso_home,
            &iso_tmp,
            ctx.real_home.as_deref(),
        )?;
        cmd.args(bwrap_args);
        Ok(cmd)
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (
            ctx,
            bin,
            workspace_root,
            sandbox_dir,
            args,
            build_verify_bwrap_args,
        );
        Err(SandboxError::PolicyViolation(
            "OS sandbox unavailable on this platform".into(),
        ))
    }
}
