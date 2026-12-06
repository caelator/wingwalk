#![forbid(unsafe_code)]

use crate::context::{AdapterSandboxExtra, OsSandboxMode, SandboxContext};
use std::ffi::OsString;
use std::path::Path;

/// Sensitive top-level workspace paths masked read-only (or `/dev/null`) inside Linux `bwrap`
/// workspaces so AI CLIs cannot read `.env` or overwrite build/git control files.
const BWRAP_MASKED_READ_FILES: &[&str] = &[".env", ".env.local", ".env.production"];
const BWRAP_READONLY_WORKSPACE_PATHS: &[&str] = &[
    ".git",
    ".cargo",
    ".github",
    ".husky",
    "Cargo.toml",
    "Cargo.lock",
    "build.rs",
    "package.json",
    "wingwalk.toml",
];

/// Builds deterministic Linux `bwrap` confinement arguments for AI CLI subprocesses.
///
/// Enforces:
/// - `--die-with-parent`, `--new-session`, `--unshare-pid`
/// - `--unshare-net` whenever `extra.disable_network` is true
/// - Read-only root (`--ro-bind / /`) and tmpfs-masked `$HOME` (no `~/.ssh`, `~/.aws`, etc.)
/// - Sensitive workspace file masking (`.env*` -> `/dev/null`, build/VCS files -> `--ro-bind`)
#[must_use]
pub fn build_bwrap_args(
    ctx: &SandboxContext,
    mode: &OsSandboxMode<'_>,
    extra: &AdapterSandboxExtra<'_>,
    bin: &Path,
    args: &[OsString],
) -> Vec<OsString> {
    let mut out: Vec<OsString> = vec![
        OsString::from("--die-with-parent"),
        OsString::from("--new-session"),
        OsString::from("--unshare-pid"),
    ];

    if extra.disable_network {
        out.push(OsString::from("--unshare-net"));
    }

    out.extend([
        OsString::from("--ro-bind"),
        OsString::from("/"),
        OsString::from("/"),
    ]);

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

    if let Some(ref rh) = ctx.real_home {
        out.push(OsString::from("--tmpfs"));
        out.push(rh.as_os_str().to_owned());
        if let Some(cfg_rel) = adapter_cfg {
            let cfg_path = rh.join(cfg_rel.trim_start_matches('/'));
            if cfg_path.exists() {
                out.push(OsString::from("--ro-bind"));
                out.push(cfg_path.as_os_str().to_owned());
                out.push(cfg_path.as_os_str().to_owned());
            }
        }
    }

    out.push(OsString::from("--bind"));
    out.push(sandbox_dir.as_os_str().to_owned());
    out.push(sandbox_dir.as_os_str().to_owned());

    if let Some(ws) = ws_opt {
        out.push(OsString::from("--bind"));
        out.push(ws.as_os_str().to_owned());
        out.push(ws.as_os_str().to_owned());

        for ro_rel in BWRAP_READONLY_WORKSPACE_PATHS {
            let p = ws.join(ro_rel);
            if p.exists() {
                out.push(OsString::from("--ro-bind"));
                out.push(p.as_os_str().to_owned());
                out.push(p.as_os_str().to_owned());
            }
        }
        for env_rel in BWRAP_MASKED_READ_FILES {
            let p = ws.join(env_rel);
            if p.is_file() {
                out.push(OsString::from("--ro-bind"));
                out.push(OsString::from("/dev/null"));
                out.push(p.as_os_str().to_owned());
            }
        }
    }

    for d in extra_dirs {
        if d.exists() {
            out.push(OsString::from("--ro-bind"));
            out.push(d.as_os_str().to_owned());
            out.push(d.as_os_str().to_owned());
            for env_rel in BWRAP_MASKED_READ_FILES {
                let p = d.join(env_rel);
                if p.is_file() {
                    out.push(OsString::from("--ro-bind"));
                    out.push(OsString::from("/dev/null"));
                    out.push(p.as_os_str().to_owned());
                }
            }
        }
    }

    for f in extra.extra_read_files {
        if f.exists() {
            out.push(OsString::from("--ro-bind"));
            out.push(f.as_os_str().to_owned());
            out.push(f.as_os_str().to_owned());
        }
    }

    for w in extra.extra_write_dirs {
        if w.exists() {
            out.push(OsString::from("--bind"));
            out.push(w.as_os_str().to_owned());
            out.push(w.as_os_str().to_owned());
        }
    }

    out.push(OsString::from("--"));
    out.push(bin.as_os_str().to_owned());
    out.extend(args.iter().cloned());
    out
}

/// Builds deterministic Linux `bwrap` confinement arguments for `verify_cmd` / `build_cmd` runners.
///
/// Enforces `--unshare-net` whenever `!ctx.allow_verify_network`, masks `$HOME` with `--tmpfs`
/// (re-mounting only read-only `.cargo`/`.rustup` if present), and restricts writes strictly to
/// `workspace_root` and `sandbox_dir`.
#[must_use]
pub fn build_verify_bwrap_args(
    ctx: &SandboxContext,
    workspace_root: &Path,
    sandbox_dir: &Path,
    bin: &Path,
    args: &[OsString],
) -> Vec<OsString> {
    let mut out: Vec<OsString> = vec![
        OsString::from("--die-with-parent"),
        OsString::from("--new-session"),
        OsString::from("--unshare-pid"),
    ];

    if !ctx.allow_verify_network {
        out.push(OsString::from("--unshare-net"));
    }

    out.extend([
        OsString::from("--ro-bind"),
        OsString::from("/"),
        OsString::from("/"),
    ]);

    if let Some(ref rh) = ctx.real_home {
        out.push(OsString::from("--tmpfs"));
        out.push(rh.as_os_str().to_owned());
        for rel in [".cargo", ".rustup"] {
            let p = rh.join(rel);
            if p.exists() {
                out.push(OsString::from("--ro-bind"));
                out.push(p.as_os_str().to_owned());
                out.push(p.as_os_str().to_owned());
            }
        }
    }

    out.push(OsString::from("--bind"));
    out.push(sandbox_dir.as_os_str().to_owned());
    out.push(sandbox_dir.as_os_str().to_owned());

    out.push(OsString::from("--bind"));
    out.push(workspace_root.as_os_str().to_owned());
    out.push(workspace_root.as_os_str().to_owned());

    for env_rel in BWRAP_MASKED_READ_FILES {
        let p = workspace_root.join(env_rel);
        if p.is_file() {
            out.push(OsString::from("--ro-bind"));
            out.push(OsString::from("/dev/null"));
            out.push(p.as_os_str().to_owned());
        }
    }

    out.push(OsString::from("--"));
    out.push(bin.as_os_str().to_owned());
    out.extend(args.iter().cloned());
    out
}
