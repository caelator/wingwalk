#![forbid(unsafe_code)]

//! Workspace repair policy, path confinement, symlink rejection, sensitive-file denylist,
//! and hardened `git` command construction.

use crate::error::{RepairError, Result};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use wingwalk_auth::HARDENED_GIT_FLAGS;

/// Optional macOS `.app` bundle installation & ad-hoc codesign target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MacOsBundleTarget {
    pub built_binary: PathBuf,
    pub bundle_binary: PathBuf,
    pub app_bundle: PathBuf,
}

impl MacOsBundleTarget {
    /// Resolves `built_binary` relative to `workspace_root/target/release/` or `workspace_root/`.
    #[must_use]
    pub fn resolve_built_binary(&self, workspace_root: &Path) -> PathBuf {
        if self.built_binary.is_absolute() {
            return self.built_binary.clone();
        }
        let release_candidate = workspace_root
            .join("target")
            .join("release")
            .join(&self.built_binary);
        if release_candidate.is_file() {
            return release_candidate;
        }
        let ws_candidate = workspace_root.join(&self.built_binary);
        if ws_candidate.is_file() {
            return ws_candidate;
        }
        release_candidate
    }
}

/// Guardrails controlling how repairs are staged, validated, promoted, verified, and deployed.
#[derive(Clone, Debug)]
pub struct RepairPolicy {
    pub workspace_root: PathBuf,
    /// Allowed lowercase file extensions (without leading dot). Defaults to `["rs"]`.
    pub allowed_extensions: Vec<String>,
    pub verify_tests: bool,
    pub test_args: Vec<String>,
    pub build_release: bool,
    pub build_args: Vec<String>,
    pub macos_bundle: Option<MacOsBundleTarget>,
    pub execute_cargo: bool,
    pub auto_relaunch: bool,
    pub verify_cmd: Option<Vec<String>>,
    pub build_cmd: Option<Vec<String>>,
    pub deploy_cmd: Option<Vec<String>>,
    pub relaunch_cmd: Option<Vec<String>>,
    pub isolated_worktree: bool,
    /// Fail-closed default: `false` (never execute code in a worktree prior to human review).
    pub auto_test_in_worktree: bool,
    pub require_diff_approval: bool,
    pub require_signed_head: bool,
    pub allowed_signers_path: Option<PathBuf>,
}

impl RepairPolicy {
    /// Creates a hardened default repair policy (`["rs"]`, isolated worktree, diff approval
    /// required, `auto_test_in_worktree = false`, `auto_relaunch = false`).
    #[must_use]
    pub fn new(workspace_root: impl Into<PathBuf>) -> Self {
        Self {
            workspace_root: workspace_root.into(),
            allowed_extensions: vec!["rs".into()],
            verify_tests: true,
            test_args: vec!["test".into()],
            build_release: true,
            build_args: vec!["build".into(), "--release".into()],
            macos_bundle: None,
            execute_cargo: true,
            auto_relaunch: false,
            verify_cmd: None,
            build_cmd: None,
            deploy_cmd: None,
            relaunch_cmd: None,
            isolated_worktree: true,
            auto_test_in_worktree: false,
            require_diff_approval: true,
            require_signed_head: false,
            allowed_signers_path: None,
        }
    }

    /// Creates a dry-run policy that checks extension & sensitive-file policy without running builds.
    #[must_use]
    pub fn dry_run(workspace_root: impl Into<PathBuf>) -> Self {
        Self {
            execute_cargo: false,
            auto_relaunch: false,
            isolated_worktree: false,
            require_diff_approval: false,
            ..Self::new(workspace_root)
        }
    }
}

/// Hardened `git` command builder disabling repository-controlled hooks, fsmonitor, external
/// diffs, ext protocol, SSH overrides, LFS smudge/clean filters, global gitconfig, and ambient
/// `GIT_*` directory redirection env vars.
#[must_use]
pub fn safe_git_command(workspace_root: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.args(HARDENED_GIT_FLAGS)
        .args(["-c", "filter.lfs.smudge=", "-c", "filter.lfs.clean="])
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
        .env_remove("GIT_EXEC_PATH")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("GIT_CONFIG_COUNT")
        .current_dir(workspace_root)
        .stdin(Stdio::null());
    cmd
}

/// POSIX single-quote escaping for safe human-readable command formatting.
#[must_use]
pub fn shell_quote_argv(argv: &[String]) -> String {
    argv.iter()
        .map(|arg| {
            if arg.is_empty() {
                "''".to_owned()
            } else if arg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b':'))
            {
                arg.clone()
            } else {
                format!("'{}'", arg.replace('\'', "'\\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Normalizes a relative path into forward-slash UTF-8 string form.
#[must_use]
pub fn normalize_rel_path(rel: &Path) -> String {
    rel.to_string_lossy().replace('\\', "/")
}

/// Validates that `rel` is a safe relative repository path without traversal, NUL/CRLF/control
/// characters, or root prefix.
pub fn validate_rel_path(rel: &Path) -> Result<()> {
    let raw = rel.to_string_lossy();
    if raw.trim().is_empty()
        || raw
            .bytes()
            .any(|b| b == 0 || b == b'\r' || b == b'\n' || b.is_ascii_control())
    {
        return Err(RepairError::PolicyViolation(
            "empty or control-char-containing relative path".into(),
        ));
    }
    if rel.is_absolute()
        || rel.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err(RepairError::PolicyViolation(format!(
            "blocked path-traversal target `{raw}`"
        )));
    }
    Ok(())
}

/// Returns `true` if any prefix component of `root.join(rel)` is a symbolic link.
#[must_use]
pub fn path_has_symlink_component(root: &Path, rel: &Path) -> bool {
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            if let Ok(meta) = fs::symlink_metadata(&cur)
                && meta.file_type().is_symlink()
            {
                return true;
            }
        }
    }
    false
}

/// Verifies `candidate` (or its nearest existing ancestor) canonicalizes strictly within `canonical_root`,
/// rejecting dangling symlinks even when called standalone.
#[must_use]
pub fn canonical_path_within_root(canonical_root: &Path, candidate: &Path) -> bool {
    if let Ok(meta) = fs::symlink_metadata(candidate) {
        if meta.file_type().is_symlink() {
            return false;
        }
        return fs::canonicalize(candidate)
            .map(|c| c.starts_with(canonical_root))
            .unwrap_or(false);
    }
    let mut ancestor = candidate.parent();
    while let Some(a) = ancestor {
        if let Ok(meta) = fs::symlink_metadata(a) {
            if meta.file_type().is_symlink() {
                return false;
            }
            return fs::canonicalize(a)
                .map(|c| c.starts_with(canonical_root))
                .unwrap_or(false);
        }
        ancestor = a.parent();
    }
    false
}

/// Returns `true` when `rel` targets a sensitive build, manifest, config, IDE, or VCS control file
/// that an AI patch must never modify even if its extension is in `allowed_extensions`.
#[must_use]
pub fn is_blocked_sensitive_path(rel: &Path) -> bool {
    let norm = normalize_rel_path(rel).to_ascii_lowercase();
    let segments: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    let mut prev_scripts = false;
    for seg in &segments {
        if matches!(
            *seg,
            ".git" | ".cargo" | ".github" | ".husky" | ".vscode" | ".idea" | ".chaosagent"
        ) {
            return true;
        }
        if prev_scripts && *seg == "release" {
            return true;
        }
        prev_scripts = *seg == "scripts";
    }

    let file = segments.last().copied().unwrap_or("");
    if segments
        .iter()
        .take(segments.len().saturating_sub(1))
        .any(|s| *s == "scripts")
        && file.ends_with(".sh")
    {
        return true;
    }
    if matches!(
        file,
        "wingwalk.toml"
            | "build.rs"
            | "cargo.toml"
            | "cargo.lock"
            | "package.swift"
            | ".gitmodules"
            | ".gitattributes"
            | "package.json"
            | "package-lock.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "bun.lockb"
            | ".npmrc"
            | "pyproject.toml"
            | "setup.py"
            | "setup.cfg"
            | "conftest.py"
            | "makefile"
            | "justfile"
            | "dockerfile"
            | "fly.toml"
            | "rust-toolchain"
            | "rust-toolchain.toml"
            | ".env"
    ) {
        return true;
    }

    if file.starts_with(".env.")
        || file.starts_with(".wingwalk")
        || file.starts_with("dockerfile.")
        || (file.starts_with("fly.") && file.ends_with(".toml"))
    {
        return true;
    }

    file.starts_with("docker-compose") && (file.ends_with(".yml") || file.ends_with(".yaml"))
}

/// Enforces `allowed_extensions`, sensitive build/config denylist, symlink rejection, and
/// canonical workspace confinement against all `touched` relative paths.
///
/// NOTE: Unlike legacy `repair.rs`, this function NEVER deletes pre-existing files directly;
/// callers use the durable disk backup journal or throwaway worktree discard for safe rollback.
pub fn enforce_extension_policy(
    workspace_root: &Path,
    touched: &[String],
    allowed_extensions: &[String],
) -> Result<()> {
    let canonical_root = fs::canonicalize(workspace_root)?;
    let allowed: BTreeSet<String> = allowed_extensions
        .iter()
        .map(|s| s.trim_start_matches('.').to_ascii_lowercase())
        .collect();
    let allowed_desc = allowed.iter().cloned().collect::<Vec<_>>().join(", ");
    let mut violations = Vec::new();

    for rel_str in touched {
        let rel = Path::new(rel_str);
        if let Err(e) = validate_rel_path(rel) {
            violations.push(e.to_string());
            continue;
        }
        if path_has_symlink_component(workspace_root, rel) {
            violations.push(format!("blocked symlink target `{rel_str}`"));
            continue;
        }
        let candidate = workspace_root.join(rel);
        if !canonical_path_within_root(&canonical_root, &candidate) {
            violations.push(format!(
                "blocked path outside canonical workspace `{rel_str}`"
            ));
            continue;
        }
        if is_blocked_sensitive_path(rel) {
            violations.push(format!("blocked sensitive build/config file `{rel_str}`"));
            continue;
        }
        let ext = rel
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        if !allowed.contains(&ext) {
            violations.push(format!(
                "blocked disallowed file `{rel_str}` (allowed extensions: {allowed_desc})"
            ));
        }
    }

    if violations.is_empty() {
        Ok(())
    } else {
        Err(RepairError::PolicyViolation(violations.join("; ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_path_denylist_blocks_manifests_vcs_ide_and_case_variants() {
        for p in [
            "Cargo.toml",
            "BUILD.RS",
            ".git/config",
            ".github/workflows/ci.yml",
            ".vscode/tasks.json",
            "scripts/release/ship.sh",
            "docker-compose.prod.yaml",
            ".env.local",
        ] {
            assert!(
                is_blocked_sensitive_path(Path::new(p)),
                "expected `{p}` to be blocked"
            );
        }
        assert!(!is_blocked_sensitive_path(Path::new("src/lib.rs")));
    }

    #[test]
    fn validate_rel_path_blocks_traversal_and_absolute_paths() {
        assert!(validate_rel_path(Path::new("src/lib.rs")).is_ok());
        assert!(validate_rel_path(Path::new("../escape.rs")).is_err());
        assert!(validate_rel_path(Path::new("/etc/passwd")).is_err());
        assert!(validate_rel_path(Path::new("")).is_err());
    }
}
