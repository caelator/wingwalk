#![forbid(unsafe_code)]

use crate::context::{
    AdapterSandboxExtra, OsSandboxMode, SandboxContext, validate_adapter_config_dir,
};
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

const BWRAP_WALK_MAX_DEPTH: usize = 6;
const BWRAP_WALK_MAX_ENTRIES: usize = 4096;

/// Sensitive workspace build/VCS control files mounted read-only inside Linux `bwrap` workspaces.
const BWRAP_READONLY_WORKSPACE_NAMES: &[&str] = &[
    ".git",
    ".cargo",
    ".github",
    ".husky",
    "Cargo.toml",
    "Cargo.lock",
    "build.rs",
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "pyproject.toml",
    "setup.py",
    "wingwalk.toml",
    "Makefile",
    "Justfile",
    "Dockerfile",
];

fn is_env_secret_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == ".env" || lower.starts_with(".env.")
}

fn is_readonly_control_name(name: &str) -> bool {
    BWRAP_READONLY_WORKSPACE_NAMES
        .iter()
        .any(|pat| pat.eq_ignore_ascii_case(name))
}

fn mask_workspace_recursive(root: &Path, mask_readonly_controls: bool, out: &mut Vec<OsString>) {
    let mut visited = 0_usize;
    let mut masked_null: BTreeSet<PathBuf> = BTreeSet::new();
    let mut masked_ro: BTreeSet<PathBuf> = BTreeSet::new();
    let mut masked_tmpfs: BTreeSet<PathBuf> = BTreeSet::new();

    // Always mask top-level .git/config and .git/hooks if present (deny both read and write).
    // Applied AFTER `--ro-bind .git .git` below so child mounts are never shadowed.
    let git_dir = root.join(".git");
    if git_dir.is_dir() {
        let git_config = git_dir.join("config");
        if git_config.is_file() {
            masked_null.insert(git_config);
        }
        let git_hooks = git_dir.join("hooks");
        if git_hooks.is_dir() {
            masked_tmpfs.insert(git_hooks);
        } else if git_hooks.is_file() {
            masked_null.insert(git_hooks);
        }
    }

    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > BWRAP_WALK_MAX_DEPTH || visited >= BWRAP_WALK_MAX_ENTRIES {
            break;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        let mut entries: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
        entries.sort();
        for p in entries {
            visited += 1;
            if visited > BWRAP_WALK_MAX_ENTRIES {
                break;
            }
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if meta.is_file() && is_env_secret_name(name) {
                masked_null.insert(p);
                continue;
            }
            if mask_readonly_controls && is_readonly_control_name(name) {
                masked_ro.insert(p.clone());
                if name.eq_ignore_ascii_case(".git") {
                    continue;
                }
            }
            if meta.is_dir() {
                if matches!(name, "target" | "node_modules" | ".git" | ".build") {
                    continue;
                }
                stack.push((p, depth + 1));
            }
        }
    }

    for p in masked_ro {
        out.push(OsString::from("--ro-bind"));
        out.push(p.as_os_str().to_owned());
        out.push(p.as_os_str().to_owned());
    }
    for p in masked_tmpfs {
        out.push(OsString::from("--tmpfs"));
        out.push(p.as_os_str().to_owned());
    }
    for p in masked_null {
        out.push(OsString::from("--ro-bind"));
        out.push(OsString::from("/dev/null"));
        out.push(p.as_os_str().to_owned());
    }
}

/// Builds deterministic Linux `bwrap` confinement arguments for AI CLI subprocesses.
///
/// Enforces:
/// - `--die-with-parent`, `--new-session`, `--unshare-pid`, `--unshare-ipc`, `--unshare-uts`, `--cap-drop ALL`
/// - `--unshare-net` whenever `extra.disable_network` is true
/// - Read-only root (`--ro-bind / /`), private `--proc /proc` and `--dev /dev`, and tmpfs-masked `$HOME`
/// - Recursive sensitive workspace file masking (`.env*`, `.git/config`, `.git/hooks`, and build/VCS control files)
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
        OsString::from("--unshare-ipc"),
        OsString::from("--unshare-uts"),
        OsString::from("--cap-drop"),
        OsString::from("ALL"),
    ];

    if extra.disable_network {
        out.push(OsString::from("--unshare-net"));
    }

    out.extend([
        OsString::from("--ro-bind"),
        OsString::from("/"),
        OsString::from("/"),
        OsString::from("--proc"),
        OsString::from("/proc"),
        OsString::from("--dev"),
        OsString::from("/dev"),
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
        if let Some(cfg_rel) = adapter_cfg
            && let Ok(clean_rel) = validate_adapter_config_dir(cfg_rel)
        {
            let cfg_path = rh.join(clean_rel);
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
        mask_workspace_recursive(ws, true, &mut out);
    }

    for d in extra_dirs {
        if d.exists() {
            out.push(OsString::from("--ro-bind"));
            out.push(d.as_os_str().to_owned());
            out.push(d.as_os_str().to_owned());
            mask_workspace_recursive(d, false, &mut out);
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
/// (re-mounting only read-only `.cargo`/`.rustup` while masking `~/.cargo/credentials*`), and
/// restricts writes strictly to `workspace_root`, `sandbox_dir`, and optional `cargo_target_dir`.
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
        OsString::from("--unshare-ipc"),
        OsString::from("--unshare-uts"),
        OsString::from("--cap-drop"),
        OsString::from("ALL"),
    ];

    if !ctx.allow_verify_network {
        out.push(OsString::from("--unshare-net"));
    }

    out.extend([
        OsString::from("--ro-bind"),
        OsString::from("/"),
        OsString::from("/"),
        OsString::from("--proc"),
        OsString::from("/proc"),
        OsString::from("--dev"),
        OsString::from("/dev"),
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
        for cred_rel in [".cargo/credentials", ".cargo/credentials.toml"] {
            let cp = rh.join(cred_rel);
            if cp.is_file() {
                out.push(OsString::from("--ro-bind"));
                out.push(OsString::from("/dev/null"));
                out.push(cp.as_os_str().to_owned());
            }
        }
    }

    out.push(OsString::from("--bind"));
    out.push(sandbox_dir.as_os_str().to_owned());
    out.push(sandbox_dir.as_os_str().to_owned());

    out.push(OsString::from("--bind"));
    out.push(workspace_root.as_os_str().to_owned());
    out.push(workspace_root.as_os_str().to_owned());

    if let Some(ref td) = ctx.cargo_target_dir
        && td.exists()
    {
        out.push(OsString::from("--bind"));
        out.push(td.as_os_str().to_owned());
        out.push(td.as_os_str().to_owned());
    }

    mask_workspace_recursive(workspace_root, false, &mut out);

    out.push(OsString::from("--"));
    out.push(bin.as_os_str().to_owned());
    out.extend(args.iter().cloned());
    out
}
