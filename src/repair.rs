use crate::council::{CouncilBackend, DeliberationControl, PatchOutcome, PatchRequest};
use crate::crypto::{ct_eq, sha256_hex};
use crate::sandbox::{
    confined_build_command, create_private_dir_unique, run_command_captured, sanitize_text,
    scrubbed_build_command,
};
use crate::subject::{
    AppEvent, CalloutSubject, DefaultCanonicalizer, DeliberationMode, Diagnosis, ExplainRequest,
    ProblemCanonicalizer, RepairPhase, RepairProgress, RoutingMode, SeatLiveStatus,
};
use crate::{Error, Result};
use chrono::Utc;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

/// Optional macOS `.app` bundle installation & ad-hoc codesign target.
#[derive(Clone, Debug)]
pub struct MacOsBundleTarget {
    /// Relative path from `workspace_root/target/release/` (or explicit binary path) to copy from.
    pub built_binary: PathBuf,
    /// Destination binary inside the `.app` bundle (e.g. `/Applications/MyApp.app/Contents/MacOS/MyApp`).
    pub bundle_binary: PathBuf,
    /// Root `.app` bundle directory to codesign (`codesign --force --sign -`).
    pub app_bundle: PathBuf,
}

impl MacOsBundleTarget {
    /// Resolves `built_binary` against `workspace_root/target/release/` when relative,
    /// falling back to `workspace_root/<built_binary>` if present, or returning absolute paths as-is.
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

/// Guardrails controlling how [`WingwalkRuntime`] applies patches, validates builds, and relaunches.
#[derive(Clone, Debug)]
pub struct RepairPolicy {
    /// Root directory of the workspace that self-repair patches target.
    pub workspace_root: PathBuf,
    /// Allowed file extensions (lowercase, without dot) that a patch may create or modify.
    ///
    /// Any modified/created file outside this allowlist (or on the sensitive build/config denylist)
    /// triggers [`Error::PolicyViolation`] and deletes newly created disallowed files.
    /// Defaults to `["rs"]`.
    pub allowed_extensions: Vec<String>,
    /// Run `cargo test` (or `verify_cmd`) inside `patch_root` after diff approval.
    pub verify_tests: bool,
    /// Optional `cargo` test arguments (defaults to `["test"]`).
    pub test_args: Vec<String>,
    /// Run `cargo build --release` (or `build_cmd`) after tests pass.
    pub build_release: bool,
    /// Optional `cargo` build arguments (defaults to `["build", "--release"]`).
    pub build_args: Vec<String>,
    /// Optional macOS `.app` bundle deploy & ad-hoc codesign step (`rm -f` + `cp` + `codesign --force --sign -`).
    pub macos_bundle: Option<MacOsBundleTarget>,
    /// Whether `RepairPolicy` actually runs external verify/build commands (set `false` in dry-run/sim tests).
    pub execute_cargo: bool,
    /// Whether to spawn a detached relaunch and exit the current process when a rebuild succeeds.
    pub auto_relaunch: bool,
    /// Optional custom verification command (`[bin, arg1, ...]`); defaults to `cargo <test_args>` when `None`.
    pub verify_cmd: Option<Vec<String>>,
    /// Optional custom build command (`[bin, arg1, ...]`); defaults to `cargo <build_args>` when `None`.
    pub build_cmd: Option<Vec<String>>,
    /// Optional Gate-2 deploy command (`[bin, arg1, ...]`) executed ONLY when the user explicitly clicks Deploy.
    pub deploy_cmd: Option<Vec<String>>,
    /// Optional custom relaunch command (`[bin, arg1, ...]`) replacing binary re-exec.
    pub relaunch_cmd: Option<Vec<String>>,
    /// Run AI patch + verification inside an isolated worktree/staging copy before copying verified edits back.
    pub isolated_worktree: bool,
    /// Pause after AI patching at [`RepairPhase::AwaitingDiffApproval`] so a human reviews the diff
    /// before running `verify_cmd` or `build_cmd`.
    pub require_diff_approval: bool,
    /// Require `git verify-commit HEAD` (backed by hardware SSH/GPG key) before Gate-2 deploy runs.
    pub require_signed_head: bool,
    /// Optional `allowedSignersFile` path passed to `git verify-commit HEAD` for SSH signatures.
    pub allowed_signers_path: Option<PathBuf>,
}

impl RepairPolicy {
    /// Creates a hardened workspace repair policy (`["rs"]`, isolated worktree, diff approval required,
    /// `auto_relaunch = false`).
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
            require_diff_approval: true,
            require_signed_head: false,
            allowed_signers_path: None,
        }
    }

    /// Creates a dry-run policy that checks extension rules without running `cargo` or exiting.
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

/// Verifies that `HEAD` in `workspace_root` carries a valid cryptographic commit signature
/// (`git verify-commit HEAD`). Uses `allowed_signers` when verifying SSH `ed25519-sk` signatures.
pub fn verify_git_signed_head(workspace_root: &Path, allowed_signers: Option<&Path>) -> Result<()> {
    let mut cmd = safe_git_command(workspace_root);
    if let Some(signers) = allowed_signers {
        cmd.arg("-c").arg(format!(
            "gpg.ssh.allowedSignersFile={}",
            signers.to_string_lossy()
        ));
    }
    cmd.args(["verify-commit", "HEAD"]);
    let out = cmd.output().map_err(|e| {
        Error::PolicyViolation(format!("failed to invoke git verify-commit HEAD: {e}"))
    })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(Error::PolicyViolation(format!(
            "deploy blocked: `git verify-commit HEAD` failed ({})",
            sanitize_text(stderr.trim(), 240)
        )));
    }
    Ok(())
}

/// Hardened `git` command builder disabling repository-controlled hooks/monitors/external diffs.
fn safe_git_command(workspace_root: &Path) -> std::process::Command {
    let mut cmd = std::process::Command::new("git");
    cmd.args([
        "-c",
        "core.fsmonitor=false",
        "-c",
        "diff.external=",
        "-c",
        "core.pager=cat",
        "-c",
        "protocol.ext.allow=never",
        "--no-optional-locks",
    ]);
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.current_dir(workspace_root);
    cmd.stdin(Stdio::null());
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

/// Snapshot of modification times for source files inside `root`, used to detect AI edits.
#[must_use]
pub fn snapshot_file_mtimes(root: &Path) -> BTreeMap<PathBuf, SystemTime> {
    let mut map = BTreeMap::new();
    collect_mtimes(root, root, &mut map);
    map
}

fn collect_mtimes(root: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, SystemTime>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == "target" || name_str == ".git" || name_str == "node_modules" {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            if let Ok(meta) = fs::symlink_metadata(&path)
                && let Ok(mtime) = meta.modified()
                && let Ok(rel) = path.strip_prefix(root)
            {
                out.insert(rel.to_path_buf(), mtime);
            }
            continue;
        }
        if ft.is_dir() {
            collect_mtimes(root, &path, out);
        } else if let Ok(meta) = fs::symlink_metadata(&path)
            && let Ok(mtime) = meta.modified()
            && let Ok(rel) = path.strip_prefix(root)
        {
            out.insert(rel.to_path_buf(), mtime);
        }
    }
}

/// Returns relative paths of files that were created, modified, or deleted between `before` and `after`.
#[must_use]
pub fn diff_modified_files(
    before: &BTreeMap<PathBuf, SystemTime>,
    after: &BTreeMap<PathBuf, SystemTime>,
) -> Vec<String> {
    let mut changed = Vec::new();
    for (rel, mtime) in after {
        let modified = match before.get(rel) {
            None => true,
            Some(prev) => prev != mtime,
        };
        if modified {
            changed.push(rel.to_string_lossy().into_owned());
        }
    }
    for rel in before.keys() {
        if !after.contains_key(rel) {
            changed.push(rel.to_string_lossy().into_owned());
        }
    }
    changed
}

fn snapshot_file_fingerprints(root: &Path) -> BTreeMap<PathBuf, (SystemTime, u64)> {
    let mut map = BTreeMap::new();
    collect_fingerprints(root, root, &mut map);
    map
}

fn collect_fingerprints(root: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, (SystemTime, u64)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == "target" || name_str == ".git" || name_str == "node_modules" {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            if let Ok(meta) = fs::symlink_metadata(&path)
                && let Ok(mtime) = meta.modified()
                && let Ok(rel) = path.strip_prefix(root)
            {
                out.insert(rel.to_path_buf(), (mtime, meta.len()));
            }
            continue;
        }
        if ft.is_dir() {
            collect_fingerprints(root, &path, out);
        } else if let Ok(meta) = fs::symlink_metadata(&path)
            && let Ok(mtime) = meta.modified()
            && let Ok(rel) = path.strip_prefix(root)
        {
            out.insert(rel.to_path_buf(), (mtime, meta.len()));
        }
    }
}

fn diff_fingerprints(
    before: &BTreeMap<PathBuf, (SystemTime, u64)>,
    after: &BTreeMap<PathBuf, (SystemTime, u64)>,
) -> Vec<String> {
    let mut changed = Vec::new();
    for (rel, fp) in after {
        if before.get(rel) != Some(fp) {
            changed.push(rel.to_string_lossy().into_owned());
        }
    }
    for rel in before.keys() {
        if !after.contains_key(rel) {
            changed.push(rel.to_string_lossy().into_owned());
        }
    }
    changed
}

fn snapshot_git_sensitive(workspace_root: &Path) -> BTreeMap<PathBuf, (SystemTime, u64)> {
    let mut out = BTreeMap::new();
    let git_dir = workspace_root.join(".git");
    if !git_dir.is_dir() {
        return out;
    }
    let config = git_dir.join("config");
    if let Ok(meta) = fs::symlink_metadata(&config)
        && let Ok(mtime) = meta.modified()
    {
        out.insert(PathBuf::from(".git/config"), (mtime, meta.len()));
    }
    let hooks_dir = git_dir.join("hooks");
    if let Ok(entries) = fs::read_dir(hooks_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if let Ok(meta) = fs::symlink_metadata(&path)
                && (meta.is_file() || meta.file_type().is_symlink())
                && let Ok(mtime) = meta.modified()
                && let Ok(rel) = path.strip_prefix(workspace_root)
            {
                out.insert(rel.to_path_buf(), (mtime, meta.len()));
            }
        }
    }
    out
}

/// Returns `true` when `rel` targets a sensitive build, manifest, config, or VCS control file
/// that an AI patch must never modify even if its file extension is in `allowed_extensions`.
#[must_use]
pub fn is_blocked_sensitive_path(rel: &Path) -> bool {
    let mut prev_scripts = false;
    for comp in rel.components() {
        if let Component::Normal(os) = comp {
            let seg = os.to_string_lossy().to_ascii_lowercase();
            if matches!(
                seg.as_str(),
                ".git" | ".cargo" | ".github" | ".husky" | ".vscode" | ".idea" | ".chaosagent"
            ) {
                return true;
            }
            if prev_scripts && seg == "release" {
                return true;
            }
            prev_scripts = seg == "scripts";
        } else {
            prev_scripts = false;
        }
    }
    let Some(file_name) = rel.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let lc = file_name.to_ascii_lowercase();
    if matches!(
        lc.as_str(),
        "wingwalk.toml"
            | "build.rs"
            | "cargo.toml"
            | "cargo.lock"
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
    if lc.starts_with(".env.")
        || lc.starts_with(".wingwalk")
        || lc.starts_with("dockerfile.")
        || (lc.starts_with("fly.") && lc.ends_with(".toml"))
    {
        return true;
    }
    if lc.starts_with("docker-compose") && (lc.ends_with(".yml") || lc.ends_with(".yaml")) {
        return true;
    }
    false
}

/// Computes an untruncated SHA-256 digest over all staged file paths and their exact on-disk
/// contents (or deletion markers) inside `root`, rejecting traversal and symlinks.
pub fn compute_staged_patch_digest(root: &Path, touched: &[String]) -> Result<String> {
    let canonical_root = fs::canonicalize(root)?;
    let unique: BTreeSet<&str> = touched
        .iter()
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .collect();
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(b"wingwalk-staged-v1\0");

    for rel_str in unique {
        let rel = Path::new(rel_str);
        if rel.is_absolute()
            || rel.components().any(|c| {
                matches!(
                    c,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            })
        {
            return Err(Error::PolicyViolation(format!(
                "blocked path-traversal target `{rel_str}`"
            )));
        }
        if path_has_symlink_component(root, rel) {
            return Err(Error::PolicyViolation(format!(
                "blocked symlink target `{rel_str}`"
            )));
        }
        let candidate = root.join(rel);
        if !canonical_path_within_root(&canonical_root, &candidate) {
            return Err(Error::PolicyViolation(format!(
                "blocked path outside canonical workspace `{rel_str}`"
            )));
        }

        buf.extend_from_slice(rel_str.as_bytes());
        buf.push(0);
        match fs::symlink_metadata(&candidate) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(Error::PolicyViolation(format!(
                    "blocked symlink target `{rel_str}`"
                )));
            }
            Ok(meta) if meta.is_file() => {
                let bytes = fs::read(&candidate)?;
                buf.push(b'F');
                buf.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
                buf.extend_from_slice(&bytes);
            }
            Ok(_) => {
                return Err(Error::PolicyViolation(format!(
                    "unsupported non-regular staged target `{rel_str}`"
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                buf.push(b'D');
                buf.extend_from_slice(&0_u64.to_be_bytes());
            }
            Err(e) => return Err(Error::Io(e)),
        }
    }

    Ok(sha256_hex(&buf))
}

fn path_has_symlink_component(root: &Path, rel: &Path) -> bool {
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

fn canonical_path_within_root(canonical_root: &Path, candidate: &Path) -> bool {
    if let Ok(canon) = fs::canonicalize(candidate) {
        return canon.starts_with(canonical_root);
    }
    let mut ancestor = candidate.parent();
    while let Some(a) = ancestor {
        if a.exists() {
            return fs::canonicalize(a)
                .map(|c| c.starts_with(canonical_root))
                .unwrap_or(false);
        }
        ancestor = a.parent();
    }
    false
}

fn rollback_or_delete_disallowed(
    workspace_root: &Path,
    rel: &Path,
    existed_before: bool,
    has_git: bool,
) -> String {
    let target = workspace_root.join(rel);
    if !existed_before {
        let _ = fs::remove_file(&target);
        return "deleted".to_owned();
    }
    let rolled_back = has_git
        && safe_git_command(workspace_root)
            .args(["checkout", "--"])
            .arg(rel)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
    if rolled_back {
        "rolled back via git".to_owned()
    } else {
        "manual revert required".to_owned()
    }
}

/// Enforces `allowed_extensions`, sensitive build/config denylist, symlink rejection, and
/// canonical `workspace_root` confinement against all modified, created, or deleted files.
pub fn enforce_extension_policy(
    workspace_root: &Path,
    before: &BTreeMap<PathBuf, SystemTime>,
    touched: &[String],
    allowed_extensions: &[String],
) -> Result<()> {
    let canonical_root = fs::canonicalize(workspace_root)?;
    let allowed: BTreeSet<String> = allowed_extensions
        .iter()
        .map(|s| s.trim_start_matches('.').to_ascii_lowercase())
        .collect();
    let allowed_desc = allowed.iter().cloned().collect::<Vec<_>>().join(", ");
    let has_git = workspace_root.join(".git").exists();
    let mut violations: Vec<String> = Vec::new();

    for rel_str in touched {
        let rel = Path::new(rel_str);
        if rel.is_absolute()
            || rel.components().any(|c| {
                matches!(
                    c,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            })
        {
            violations.push(format!("blocked path-traversal target `{rel_str}`"));
            continue;
        }

        let candidate = workspace_root.join(rel);
        let existed_before = before.contains_key(rel);
        if path_has_symlink_component(workspace_root, rel) {
            if !existed_before {
                let _ = fs::remove_file(&candidate);
            }
            violations.push(format!("blocked symlink target `{rel_str}`"));
            continue;
        }

        if !canonical_path_within_root(&canonical_root, &candidate) {
            violations.push(format!(
                "blocked path outside canonical workspace `{rel_str}`"
            ));
            continue;
        }

        if is_blocked_sensitive_path(rel) {
            let note = rollback_or_delete_disallowed(workspace_root, rel, existed_before, has_git);
            violations.push(format!(
                "blocked sensitive build/config file `{rel_str}` ({note})"
            ));
            continue;
        }

        let ext = rel
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        if !allowed.contains(&ext) {
            let note = rollback_or_delete_disallowed(workspace_root, rel, existed_before, has_git);
            violations.push(format!(
                "blocked disallowed file `{rel_str}` ({note}; allowed extensions: {allowed_desc})"
            ));
        }
    }

    if violations.is_empty() {
        Ok(())
    } else {
        Err(Error::PolicyViolation(violations.join("; ")))
    }
}

/// Scans touched paths and diff hunks for high-risk constructs that deserve human attention
/// during pre-execution diff review.
#[must_use]
pub fn scan_diff_security_warnings(touched: &[String], patch_diff: Option<&str>) -> Vec<String> {
    let mut warnings = Vec::new();
    for path in touched {
        let lc = path.to_ascii_lowercase();
        if lc.starts_with("tests/") || lc.contains("/tests/") || lc.ends_with("_test.rs") {
            warnings.push(format!(
                "patch touches test file `{path}` (runs during verification)"
            ));
        }
    }
    if let Some(diff) = patch_diff {
        let patterns = [
            ("#[test]", "adds or modifies `#[test]` body"),
            ("#[cfg(test)]", "adds or modifies `#[cfg(test)]` block"),
            ("Command::new", "spawns OS command via `Command::new`"),
            ("#[proc_macro", "defines a procedural macro"),
            ("unsafe {", "introduces `unsafe` block"),
            ("child_process", "uses Node `child_process`"),
            ("subprocess", "uses Python `subprocess`"),
            ("os.system", "uses `os.system`"),
            ("eval(", "uses dynamic `eval(`"),
            ("exec(", "uses dynamic `exec(`"),
        ];
        let mut seen = BTreeSet::new();
        for line in diff.lines() {
            if !line.starts_with('+') || line.starts_with("+++") {
                continue;
            }
            for (needle, msg) in patterns {
                if line.contains(needle) && seen.insert(msg) {
                    warnings.push(msg.to_owned());
                }
            }
        }
    }
    warnings
}

/// Atomically installs a compiled binary via `rm -f` before `cp` and ad-hoc signs on macOS.
///
/// Unlinking first avoids Apple Silicon kernel vnode-cache signature invalidation (`EXC_BAD_ACCESS`).
pub fn install_and_codesign_binary(src: &Path, dst: &Path, sign_target: &Path) -> Result<()> {
    if !src.is_file() {
        return Err(Error::SignOrInstall(format!(
            "built binary not found: {}",
            src.display()
        )));
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    if dst.exists() {
        fs::remove_file(dst)?;
    }
    fs::copy(src, dst)?;

    #[cfg(target_os = "macos")]
    {
        let status = std::process::Command::new("/usr/bin/codesign")
            .args(["--force", "--sign", "-"])
            .arg(sign_target)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()?;
        if !status.status.success() {
            return Err(Error::SignOrInstall(format!(
                "codesign failed: {}",
                String::from_utf8_lossy(&status.stderr)
            )));
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = sign_target;

    Ok(())
}

/// Spawns a detached relaunch of `app_bundle` (macOS) or the current executable directly
/// without invoking `/bin/sh -c`.
pub fn relaunch_current_app(app_bundle: Option<&Path>) -> Result<()> {
    if let Some(bundle) = app_bundle.filter(|p| p.exists()) {
        #[cfg(target_os = "macos")]
        {
            std::process::Command::new("/usr/bin/open")
                .arg("-n")
                .arg(bundle)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| Error::Relaunch(format!("spawn /usr/bin/open: {e}")))?;
            return Ok(());
        }
        #[cfg(not(target_os = "macos"))]
        let _ = bundle;
    }

    let exe =
        std::env::current_exe().map_err(|e| Error::Relaunch(format!("locate current_exe: {e}")))?;
    std::process::Command::new(&exe)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| Error::Relaunch(format!("spawn relaunch executable: {e}")))?;
    Ok(())
}

/// Cached explain session state for one canonical problem ID.
#[derive(Clone, Debug)]
pub struct ExplainSession {
    pub canonical_id: String,
    pub subject: CalloutSubject,
    pub loading: bool,
    pub started_at_ms: u64,
    pub diagnosis: Option<Diagnosis>,
    pub error: Option<String>,
    pub history: Vec<(String, String)>,
    pub live_seats: Vec<SeatLiveStatus>,
    pub current_round: u8,
    pub total_rounds: u8,
    pub idle_warning: Option<String>,
    pub deliberation: DeliberationMode,
}

/// Summary of a background explain or self-repair task for floating status pills.
#[derive(Clone, Debug)]
pub struct BackgroundTaskSummary {
    pub canonical_id: String,
    pub subject: CalloutSubject,
    pub label: String,
    pub is_running: bool,
    pub is_repair: bool,
    pub is_error: bool,
    pub started_at_ms: u64,
}

#[derive(Clone)]
struct PrePatchBackup {
    workspace_root: PathBuf,
    existed: BTreeMap<PathBuf, Vec<u8>>,
    created: Vec<PathBuf>,
}

struct JobControl {
    cancel_tx: tokio::sync::watch::Sender<bool>,
    proceed_now_tx: tokio::sync::watch::Sender<bool>,
    extra_wait_secs: Arc<AtomicU64>,
}

struct StagedRepair {
    patch_root: PathBuf,
    isolation_guard: Option<IsolationGuard>,
    touched: Vec<String>,
    patch_diff: Option<String>,
    patch_sha256: String,
    before_bytes: BTreeMap<PathBuf, Vec<u8>>,
    outcome: PatchOutcome,
    policy: RepairPolicy,
    cancel_rx: tokio::sync::watch::Receiver<bool>,
}

#[derive(Default)]
struct RuntimeStore {
    explains: BTreeMap<String, ExplainSession>,
    repairs: BTreeMap<String, RepairProgress>,
    staged: BTreeMap<String, StagedRepair>,
    backups: BTreeMap<String, PrePatchBackup>,
    controls: BTreeMap<String, JobControl>,
    events: VecDeque<AppEvent>,
}

struct OwnedRuntime(Option<tokio::runtime::Runtime>);

impl OwnedRuntime {
    fn handle(&self) -> &tokio::runtime::Runtime {
        self.0.as_ref().expect("runtime active until drop")
    }
}

impl Drop for OwnedRuntime {
    fn drop(&mut self) {
        if let Some(rt) = self.0.take()
            && tokio::runtime::Handle::try_current().is_ok()
        {
            rt.shutdown_background();
        }
    }
}

/// Thread-safe coordinator managing canonical deduplication, background deliberations, and
/// guarded self-repair lifecycles for an application.
#[derive(Clone)]
pub struct WingwalkRuntime {
    tokio_rt: Arc<OwnedRuntime>,
    backend: Arc<dyn CouncilBackend>,
    canonicalizer: Arc<dyn ProblemCanonicalizer>,
    policy: RepairPolicy,
    store: Arc<RwLock<RuntimeStore>>,
    wall_timeouts: [u64; 3],
    idle_warn_secs: u64,
    heartbeat_secs: u64,
}

impl WingwalkRuntime {
    /// Builds a new runtime with the given [`CouncilBackend`] and [`RepairPolicy`].
    pub fn new(backend: Arc<dyn CouncilBackend>, policy: RepairPolicy) -> Result<Self> {
        let tokio_rt = Arc::new(OwnedRuntime(Some(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .enable_all()
                .build()?,
        )));
        Ok(Self {
            tokio_rt,
            backend,
            canonicalizer: Arc::new(DefaultCanonicalizer),
            policy,
            store: Arc::new(RwLock::new(RuntimeStore::default())),
            wall_timeouts: [180, 600, 900],
            idle_warn_secs: 90,
            heartbeat_secs: 15,
        })
    }

    /// Configures per-protocol timeout ceilings (`[parallel, collaborate, murderboard]`), idle warning
    /// threshold, and heartbeat interval in seconds.
    #[must_use]
    pub const fn with_timeouts(
        mut self,
        wall_timeouts: [u64; 3],
        idle_warn_secs: u64,
        heartbeat_secs: u64,
    ) -> Self {
        self.wall_timeouts = wall_timeouts;
        self.idle_warn_secs = idle_warn_secs;
        self.heartbeat_secs = heartbeat_secs;
        self
    }

    /// Returns the active [`RepairPolicy`].
    #[must_use]
    pub const fn policy(&self) -> &RepairPolicy {
        &self.policy
    }

    /// Records a bounded telemetry event or error into the rolling 50-entry ring buffer.
    pub fn log_event(
        &self,
        level: impl Into<String>,
        source: impl Into<String>,
        message: impl Into<String>,
    ) {
        const MAX_EVENTS: usize = 50;
        let ev = AppEvent {
            timestamp_ms: now_ms(),
            level: sanitize_text(&level.into(), 24),
            source: sanitize_text(&source.into(), 48),
            message: sanitize_text(&message.into(), 300),
        };
        let mut guard = self.store.write().unwrap_or_else(|e| e.into_inner());
        if guard.events.len() >= MAX_EVENTS {
            guard.events.pop_front();
        }
        guard.events.push_back(ev);
    }

    /// Returns a snapshot of recent events from the rolling ring buffer.
    #[must_use]
    pub fn recent_events(&self) -> Vec<AppEvent> {
        self.store
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .events
            .iter()
            .cloned()
            .collect()
    }

    /// Returns all known canonical explain sessions (ordered by ID).
    #[must_use]
    pub fn all_sessions(&self) -> Vec<ExplainSession> {
        self.store
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .explains
            .values()
            .cloned()
            .collect()
    }

    /// Attaches a custom [`ProblemCanonicalizer`] so multiple UI alerts map to one shared session.
    #[must_use]
    pub fn with_canonicalizer(mut self, canonicalizer: Arc<dyn ProblemCanonicalizer>) -> Self {
        self.canonicalizer = canonicalizer;
        self
    }

    /// Canonicalizes `subject` using the configured [`ProblemCanonicalizer`].
    #[must_use]
    pub fn canonicalize(&self, subject: CalloutSubject) -> CalloutSubject {
        self.canonicalizer.canonicalize(subject)
    }

    /// Lists seats currently available on the configured backend.
    #[must_use]
    pub fn available_seats(&self) -> Vec<crate::council::SeatSpec> {
        self.backend.available_seats()
    }

    /// Returns a cloned snapshot of an existing explain session, if present.
    #[must_use]
    pub fn explain_session(&self, canonical_id: &str) -> Option<ExplainSession> {
        self.store
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .explains
            .get(canonical_id)
            .cloned()
    }

    /// Returns a cloned snapshot of a repair job's progress, if present.
    #[must_use]
    pub fn repair_progress(&self, canonical_id: &str) -> Option<RepairProgress> {
        self.store
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .repairs
            .get(canonical_id)
            .cloned()
    }

    /// Inserts or updates a pre-built explain session (useful for rendering deterministic docs/tests).
    pub fn seed_explain_session(&self, session: ExplainSession) {
        self.store
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .explains
            .insert(session.canonical_id.clone(), session);
    }

    /// Inserts or updates a pre-built repair progress record (useful for deterministic docs/tests).
    pub fn seed_repair_progress(&self, canonical_id: impl Into<String>, progress: RepairProgress) {
        self.store
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .repairs
            .insert(canonical_id.into(), progress);
    }

    /// Returns active and completed background task summaries across all canonical problems.
    #[must_use]
    pub fn background_tasks(&self) -> Vec<BackgroundTaskSummary> {
        let guard = self.store.read().unwrap_or_else(|e| e.into_inner());
        let mut items = Vec::new();
        for (id, exp) in &guard.explains {
            if let Some(rep) = guard.repairs.get(id)
                && rep.phase != RepairPhase::Idle
            {
                items.push(BackgroundTaskSummary {
                    canonical_id: id.clone(),
                    subject: exp.subject.clone(),
                    label: rep.status_line.clone(),
                    is_running: rep.phase.is_active(),
                    is_repair: true,
                    is_error: rep.phase == RepairPhase::Failed,
                    started_at_ms: rep.started_at_ms,
                });
                continue;
            }
            if exp.loading || exp.error.is_some() {
                items.push(BackgroundTaskSummary {
                    canonical_id: id.clone(),
                    subject: exp.subject.clone(),
                    label: if exp.loading {
                        format!("Analyzing {}…", exp.subject.title)
                    } else {
                        format!("Explain error: {}", exp.subject.title)
                    },
                    is_running: exp.loading,
                    is_repair: false,
                    is_error: exp.error.is_some(),
                    started_at_ms: exp.started_at_ms,
                });
            }
        }
        items
    }

    /// Triggers an asynchronous explanation request for `subject` (canonicalized & deduplicated).
    pub fn request_explain(
        &self,
        subject: CalloutSubject,
        routing: RoutingMode,
        user_prompt: Option<String>,
        app_context: Value,
        force_refresh: bool,
    ) -> String {
        self.request_explain_with_options(
            subject,
            routing,
            DeliberationMode::Parallel,
            Vec::new(),
            None,
            user_prompt,
            app_context,
            force_refresh,
        )
    }

    /// Triggers an asynchronous explanation with explicit deliberation protocol (`Parallel`,
    /// `Collaborate`, or `Murderboard`) and `1..N` seat selection.
    #[allow(clippy::too_many_arguments)]
    pub fn request_explain_with_options(
        &self,
        subject: CalloutSubject,
        routing: RoutingMode,
        deliberation: DeliberationMode,
        selected_seats: Vec<String>,
        seat_count: Option<usize>,
        user_prompt: Option<String>,
        app_context: Value,
        force_refresh: bool,
    ) -> String {
        let canon = self.canonicalize(subject);
        let id = canon.element_id.clone();
        let total_rounds: u8 = match deliberation {
            DeliberationMode::Parallel => 1,
            DeliberationMode::Collaborate | DeliberationMode::Murderboard => 2,
        };

        let (prior_turns, exclude_seat_id, recent_events, ctrl) = {
            let mut guard = self.store.write().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = guard.explains.get(&id) {
                if existing.loading {
                    return id;
                }
                if existing.diagnosis.is_some() && !force_refresh && user_prompt.is_none() {
                    return id;
                }
            }
            let prev = guard.explains.get(&id).cloned();
            let prior_turns = prev.as_ref().map(|e| e.history.clone()).unwrap_or_default();
            let mut history = prior_turns.clone();
            if let Some(ref q) = user_prompt {
                history.push(("user".into(), q.clone()));
            }
            let exclude = prev
                .as_ref()
                .and_then(|e| e.diagnosis.as_ref())
                .and_then(|d| d.seat_notes.first())
                .map(|s| s.seat_id.clone());

            guard.explains.insert(
                id.clone(),
                ExplainSession {
                    canonical_id: id.clone(),
                    subject: canon.clone(),
                    loading: true,
                    started_at_ms: now_ms(),
                    diagnosis: prev.and_then(|e| e.diagnosis),
                    error: None,
                    history,
                    live_seats: Vec::new(),
                    current_round: 1,
                    total_rounds,
                    idle_warning: None,
                    deliberation,
                },
            );

            let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
            let (proceed_now_tx, proceed_now_rx) = tokio::sync::watch::channel(false);
            let extra_wait_secs = Arc::new(AtomicU64::new(0));
            guard.controls.insert(
                id.clone(),
                JobControl {
                    cancel_tx,
                    proceed_now_tx,
                    extra_wait_secs: Arc::clone(&extra_wait_secs),
                },
            );

            let recent_events: Vec<AppEvent> = guard.events.iter().cloned().collect();
            let wall_timeout_secs = match deliberation {
                DeliberationMode::Parallel => self.wall_timeouts[0],
                DeliberationMode::Collaborate => self.wall_timeouts[1],
                DeliberationMode::Murderboard => self.wall_timeouts[2],
            };

            let store_for_status = Arc::clone(&self.store);
            let id_for_status = id.clone();
            let on_seat_status = Arc::new(move |status: SeatLiveStatus| {
                let mut g = store_for_status.write().unwrap_or_else(|e| e.into_inner());
                if let Some(sess) = g.explains.get_mut(&id_for_status) {
                    sess.current_round = sess.current_round.max(status.round);
                    if status.state == "idle_warn" {
                        sess.idle_warning = Some(format!(
                            "{} ({}) has been quiet for >90s — Keep Waiting, Proceed Without Seat, or Cancel.",
                            status.office, status.seat_id
                        ));
                    }
                    if let Some(slot) = sess
                        .live_seats
                        .iter_mut()
                        .find(|s| s.seat_id == status.seat_id && s.round == status.round)
                    {
                        *slot = status;
                    } else {
                        sess.live_seats.push(status);
                    }
                }
            });

            let store_for_cp = Arc::clone(&self.store);
            let id_for_cp = id.clone();
            let on_round_checkpoint = Arc::new(move |round: u8, total: u8, diag: Diagnosis| {
                let mut g = store_for_cp.write().unwrap_or_else(|e| e.into_inner());
                if let Some(sess) = g.explains.get_mut(&id_for_cp) {
                    sess.current_round = (round + 1).min(total);
                    sess.diagnosis = Some(diag);
                }
            });

            let ctrl = DeliberationControl {
                cancel_rx,
                proceed_now_rx,
                extra_wait_secs,
                wall_timeout_secs,
                idle_warn_secs: self.idle_warn_secs,
                heartbeat_secs: self.heartbeat_secs,
                on_seat_status: Some(on_seat_status),
                on_round_checkpoint: Some(on_round_checkpoint),
            };
            (prior_turns, exclude, recent_events, ctrl)
        };

        let backend = Arc::clone(&self.backend);
        let store = Arc::clone(&self.store);
        let id_clone = id.clone();

        self.tokio_rt.handle().spawn(async move {
            let req = ExplainRequest {
                subject: canon,
                routing,
                user_prompt,
                prior_turns,
                app_context,
                exclude_seat_id,
                deliberation,
                selected_seats,
                seat_count,
                recent_events,
            };
            let res = backend.explain_controlled(req, ctrl).await;
            let mut guard = store.write().unwrap_or_else(|e| e.into_inner());
            guard.controls.remove(&id_clone);
            if let Some(entry) = guard.explains.get_mut(&id_clone) {
                entry.loading = false;
                entry.idle_warning = None;
                match res {
                    Ok(diag) => {
                        entry
                            .history
                            .push(("assistant".into(), diag.headline.clone()));
                        entry.diagnosis = Some(diag);
                        entry.error = None;
                    }
                    Err(e) => {
                        entry.error = Some(e.to_string());
                    }
                }
            }
        });

        id
    }

    /// Cancels an active explain or repair job immediately, terminating spawned child processes.
    pub fn cancel_job(&self, canonical_id: &str) -> bool {
        let mut guard = self.store.write().unwrap_or_else(|e| e.into_inner());
        let signaled = if let Some(ctrl) = guard.controls.get(canonical_id) {
            let _ = ctrl.cancel_tx.send(true);
            true
        } else {
            false
        };
        guard.staged.remove(canonical_id);
        if let Some(exp) = guard.explains.get_mut(canonical_id)
            && exp.loading
        {
            exp.loading = false;
            exp.idle_warning = None;
            exp.error = Some(Error::Canceled.to_string());
        }
        if let Some(rep) = guard.repairs.get_mut(canonical_id)
            && (rep.phase.is_active() || rep.phase.is_awaiting_approval())
        {
            rep.phase = RepairPhase::Failed;
            rep.error = Some(Error::Canceled.to_string());
        }
        signaled
    }

    /// Adds `extra_secs` to the wall-clock ceiling for an active deliberation and clears idle warning.
    pub fn extend_job_wait(&self, canonical_id: &str, extra_secs: u64) -> bool {
        let mut guard = self.store.write().unwrap_or_else(|e| e.into_inner());
        let ok = if let Some(ctrl) = guard.controls.get(canonical_id) {
            ctrl.extra_wait_secs
                .fetch_add(extra_secs, Ordering::Relaxed);
            true
        } else {
            false
        };
        if let Some(exp) = guard.explains.get_mut(canonical_id) {
            exp.idle_warning = None;
        }
        ok
    }

    /// Signals an active multi-seat round to drop remaining stalled seats and synthesize now.
    pub fn proceed_without_stalled(&self, canonical_id: &str) -> bool {
        let mut guard = self.store.write().unwrap_or_else(|e| e.into_inner());
        let ok = if let Some(ctrl) = guard.controls.get(canonical_id) {
            let _ = ctrl.proceed_now_tx.send(true);
            true
        } else {
            false
        };
        if let Some(exp) = guard.explains.get_mut(canonical_id) {
            exp.idle_warning = None;
        }
        ok
    }

    /// Starts the guarded multi-stage self-repair pipeline for `subject` + `diagnosis`.
    pub fn request_repair(
        &self,
        subject: CalloutSubject,
        diagnosis: Diagnosis,
        routing: RoutingMode,
        user_notes: Option<String>,
    ) -> String {
        self.request_repair_with_override(subject, diagnosis, routing, user_notes, false)
    }

    /// Starts the guarded self-repair pipeline, enforcing `diagnosis.can_fix` and
    /// `diagnosis.murderboard_blocked` (unless `allow_murderboard_override` is `true`).
    pub fn request_repair_with_override(
        &self,
        subject: CalloutSubject,
        diagnosis: Diagnosis,
        routing: RoutingMode,
        user_notes: Option<String>,
        allow_murderboard_override: bool,
    ) -> String {
        let canon = self.canonicalize(subject);
        let id = canon.element_id.clone();

        if !diagnosis.can_fix {
            let mut guard = self.store.write().unwrap_or_else(|e| e.into_inner());
            guard.repairs.insert(
                id.clone(),
                RepairProgress {
                    phase: RepairPhase::Failed,
                    status_line: "Repair blocked by diagnosis policy.".into(),
                    error: Some(
                        Error::PolicyViolation("diagnosis does not authorize a code fix".into())
                            .to_string(),
                    ),
                    started_at_ms: now_ms(),
                    ..Default::default()
                },
            );
            return id;
        }

        if diagnosis.murderboard_blocked && !allow_murderboard_override {
            let mut guard = self.store.write().unwrap_or_else(|e| e.into_inner());
            guard.repairs.insert(
                id.clone(),
                RepairProgress {
                    phase: RepairPhase::Failed,
                    status_line: "Repair blocked by Murderboard objection.".into(),
                    error: Some(
                        Error::PolicyViolation(
                            "murderboard blocked this repair; explicit override required".into(),
                        )
                        .to_string(),
                    ),
                    started_at_ms: now_ms(),
                    ..Default::default()
                },
            );
            return id;
        }

        let cancel_rx = {
            let mut guard = self.store.write().unwrap_or_else(|e| e.into_inner());
            if let Some(rep) = guard.repairs.get(&id)
                && (rep.phase.is_active() || rep.phase.is_awaiting_approval())
            {
                return id;
            }
            guard.staged.remove(&id);
            guard.repairs.insert(
                id.clone(),
                RepairProgress {
                    phase: RepairPhase::DeliberatingFixPlan,
                    status_line: "Step 1/4 · Preparing guarded self-repair…".into(),
                    models_used: diagnosis.models_used.clone(),
                    started_at_ms: now_ms(),
                    ..Default::default()
                },
            );
            let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
            let (proceed_now_tx, _) = tokio::sync::watch::channel(false);
            guard.controls.insert(
                id.clone(),
                JobControl {
                    cancel_tx,
                    proceed_now_tx,
                    extra_wait_secs: Arc::new(AtomicU64::new(0)),
                },
            );
            cancel_rx
        };

        let backend = Arc::clone(&self.backend);
        let policy = self.policy.clone();
        let store = Arc::clone(&self.store);
        let id_clone = id.clone();

        self.tokio_rt.handle().spawn(async move {
            run_repair_pipeline(
                id_clone, canon, diagnosis, routing, user_notes, backend, policy, store, cancel_rx,
            )
            .await;
        });

        id
    }

    /// Approves a staged patch in [`RepairPhase::AwaitingDiffApproval`] matching `expected_patch_sha256`
    /// and resumes verification/build execution.
    pub fn approve_staged_patch(
        &self,
        canonical_id: &str,
        expected_patch_sha256: &str,
    ) -> Result<()> {
        let staged = {
            let mut guard = self.store.write().unwrap_or_else(|e| e.into_inner());
            let Some(staged_ref) = guard.staged.get(canonical_id) else {
                return Err(Error::PolicyViolation(
                    "no staged patch awaiting diff approval".into(),
                ));
            };
            if !ct_eq(
                staged_ref.patch_sha256.as_bytes(),
                expected_patch_sha256.trim().as_bytes(),
            ) {
                return Err(Error::PolicyViolation(
                    "patch digest mismatch; inspect latest diff before approving".into(),
                ));
            }
            let staged = guard.staged.remove(canonical_id).ok_or_else(|| {
                Error::PolicyViolation("no staged patch awaiting diff approval".into())
            })?;
            if let Some(rep) = guard.repairs.get_mut(canonical_id) {
                rep.phase = RepairPhase::TestingAndBuilding;
                rep.status_line = "Step 3/4 · Diff approved — running verification & build…".into();
            }
            staged
        };

        let id_clone = canonical_id.to_owned();
        let store = Arc::clone(&self.store);
        self.tokio_rt.handle().spawn(async move {
            finalize_repair_execution(id_clone, staged, store).await;
        });
        Ok(())
    }

    /// Rejects a staged patch during diff review, dropping the isolated worktree/staging dir
    /// without touching the live workspace (or rolling back non-isolated live edits).
    pub fn reject_staged_patch(&self, canonical_id: &str) -> Result<()> {
        let staged = {
            let mut guard = self.store.write().unwrap_or_else(|e| e.into_inner());
            let staged = guard.staged.remove(canonical_id).ok_or_else(|| {
                Error::PolicyViolation("no staged patch awaiting diff approval".into())
            })?;
            guard.controls.remove(canonical_id);
            staged
        };

        if staged.isolation_guard.is_none() {
            let canon_root = fs::canonicalize(&staged.patch_root)?;
            for rel_str in &staged.touched {
                let rel = Path::new(rel_str);
                if rel.is_absolute()
                    || rel.components().any(|c| {
                        matches!(
                            c,
                            Component::ParentDir | Component::RootDir | Component::Prefix(_)
                        )
                    })
                    || path_has_symlink_component(&staged.patch_root, rel)
                {
                    continue;
                }
                let target = staged.patch_root.join(rel);
                if !canonical_path_within_root(&canon_root, &target) {
                    continue;
                }
                if let Some(orig_bytes) = staged.before_bytes.get(rel) {
                    if let Some(parent) = target.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    fs::write(&target, orig_bytes)?;
                } else if fs::symlink_metadata(&target)
                    .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
                {
                    fs::remove_file(&target)?;
                }
            }
        }
        drop(staged);

        let mut guard = self.store.write().unwrap_or_else(|e| e.into_inner());
        if let Some(rep) = guard.repairs.get_mut(canonical_id) {
            rep.phase = RepairPhase::Failed;
            rep.status_line = "Patch rejected during diff review.".into();
            rep.error = Some("Patch rejected during diff review".into());
        }
        Ok(())
    }

    /// Restores byte-exact pre-patch contents (never clobbering prior uncommitted edits) and
    /// deletes files created during the repair job.
    pub fn revert_repair(&self, canonical_id: &str) -> Result<Vec<String>> {
        let backup = {
            let guard = self.store.read().unwrap_or_else(|e| e.into_inner());
            guard.backups.get(canonical_id).cloned().ok_or_else(|| {
                Error::PolicyViolation("no pre-patch backup available to revert".into())
            })?
        };

        let canon_root = fs::canonicalize(&backup.workspace_root)?;
        let validate_rel = |rel: &Path| -> Result<PathBuf> {
            if rel.is_absolute()
                || rel.components().any(|c| {
                    matches!(
                        c,
                        Component::ParentDir | Component::RootDir | Component::Prefix(_)
                    )
                })
                || path_has_symlink_component(&backup.workspace_root, rel)
            {
                return Err(Error::PolicyViolation(format!(
                    "blocked unsafe revert path `{}`",
                    rel.display()
                )));
            }
            let full = backup.workspace_root.join(rel);
            if !canonical_path_within_root(&canon_root, &full) {
                return Err(Error::PolicyViolation(format!(
                    "blocked revert path outside workspace `{}`",
                    rel.display()
                )));
            }
            Ok(full)
        };

        let mut restored = Vec::new();
        for (rel, bytes) in &backup.existed {
            let full = validate_rel(rel)?;
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&full, bytes)?;
            restored.push(rel.to_string_lossy().into_owned());
        }
        for rel in &backup.created {
            let full = validate_rel(rel)?;
            if fs::symlink_metadata(&full).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
            {
                fs::remove_file(&full)?;
            }
            restored.push(rel.to_string_lossy().into_owned());
        }

        let mut guard = self.store.write().unwrap_or_else(|e| e.into_inner());
        guard.backups.remove(canonical_id);
        if let Some(rep) = guard.repairs.get_mut(canonical_id) {
            rep.can_revert = false;
            rep.reverted = true;
            rep.status_line = "Reverted to exact pre-patch state.".to_owned();
        }
        Ok(restored)
    }

    fn validate_deploy_ready(&self, canonical_id: &str) -> Result<(PathBuf, Vec<String>)> {
        let guard = self.store.read().unwrap_or_else(|e| e.into_inner());
        let rep = guard.repairs.get(canonical_id).ok_or_else(|| {
            Error::PolicyViolation("cannot deploy: no repair record for this session".into())
        })?;
        if rep.phase != RepairPhase::Completed || rep.error.is_some() || rep.reverted {
            return Err(Error::PolicyViolation(
                "cannot deploy: repair is not in a completed, non-reverted state".into(),
            ));
        }
        if self.policy.verify_tests && !rep.verified {
            return Err(Error::PolicyViolation(
                "cannot deploy: verification tests have not passed for this repair".into(),
            ));
        }
        drop(guard);

        let cmd_vec = self.policy.deploy_cmd.as_ref().ok_or_else(|| {
            Error::Config("no `repair.deploy_cmd` configured for Gate-2 deploy".into())
        })?;
        if cmd_vec.is_empty() {
            return Err(Error::Config("empty `repair.deploy_cmd`".into()));
        }
        if self.policy.require_signed_head {
            verify_git_signed_head(
                &self.policy.workspace_root,
                self.policy.allowed_signers_path.as_deref(),
            )?;
        }
        Ok((self.policy.workspace_root.clone(), cmd_vec.clone()))
    }

    /// Asynchronous Gate-2 `deploy_cmd` execution enforcing verified-completed state.
    pub async fn deploy_repair_async(&self, canonical_id: &str) -> Result<String> {
        let (ws, argv) = self.validate_deploy_ready(canonical_id)?;
        let out = run_argv_command(&ws, &argv).await?;

        let mut guard = self.store.write().unwrap_or_else(|e| e.into_inner());
        if let Some(rep) = guard.repairs.get_mut(canonical_id) {
            rep.deploy_status = Some(format!("Deployed: {}", sanitize_text(&out, 200)));
        }
        Ok(out)
    }

    /// Non-blocking Gate-2 deploy launcher for immediate-mode UI click handlers.
    pub fn request_deploy(&self, canonical_id: &str) -> Result<()> {
        let (ws, argv) = self.validate_deploy_ready(canonical_id)?;
        {
            let mut guard = self.store.write().unwrap_or_else(|e| e.into_inner());
            if let Some(rep) = guard.repairs.get_mut(canonical_id) {
                rep.deploy_status = Some("Deploying…".into());
            }
        }
        let store = Arc::clone(&self.store);
        let cid = canonical_id.to_owned();
        self.tokio_rt.handle().spawn(async move {
            let res = run_argv_command(&ws, &argv).await;
            let mut guard = store.write().unwrap_or_else(|e| e.into_inner());
            if let Some(rep) = guard.repairs.get_mut(&cid) {
                match res {
                    Ok(out) => {
                        rep.deploy_status = Some(format!("Deployed: {}", sanitize_text(&out, 200)));
                    }
                    Err(e) => {
                        rep.deploy_status = Some(format!("Deploy failed: {e}"));
                    }
                }
            }
        });
        Ok(())
    }

    /// Executes the configured Gate-2 `deploy_cmd` synchronously after verifying completed state.
    pub fn deploy_repair(&self, canonical_id: &str) -> Result<String> {
        let (ws, argv) = self.validate_deploy_ready(canonical_id)?;
        let out = run_argv_command_sync(&ws, &argv)?;

        let mut guard = self.store.write().unwrap_or_else(|e| e.into_inner());
        if let Some(rep) = guard.repairs.get_mut(canonical_id) {
            rep.deploy_status = Some(format!("Deployed: {}", sanitize_text(&out, 200)));
        }
        Ok(out)
    }

    /// Formats a clean markdown repro bundle for pasting into an IDE/issue when handing off a larger refactor.
    #[must_use]
    pub fn format_repro_bundle(&self, canonical_id: &str) -> String {
        let guard = self.store.read().unwrap_or_else(|e| e.into_inner());
        let mut out = String::new();
        if let Some(sess) = guard.explains.get(canonical_id) {
            out.push_str(&format!(
                "# Wingwalk Repro Bundle: {}\n- Category: {}\n- Value: `{}`\n- Hint: `{}`\n",
                sess.subject.title,
                sess.subject.category,
                sess.subject.current_value,
                sess.subject.ui_hint
            ));
            if let Some(ref vis) = sess.subject.visual {
                out.push_str(&format!(
                    "- Crop PNG: `{}`\n- Full Annotated PNG: `{}`\n",
                    vis.crop_png_path.display(),
                    vis.annotated_full_png_path.display()
                ));
            }
            if let Some(ref diag) = sess.diagnosis {
                out.push_str(&format!(
                    "\n## Diagnosis ({})\n**{}**\n\n{}\n\n### Proposed Fix\n{}\n{}\n",
                    diag.seat_summary,
                    diag.headline,
                    diag.what_happened,
                    diag.fix_title,
                    diag.fix_plan
                ));
            }
        }
        if !guard.events.is_empty() {
            out.push_str("\n## Recent Events\n");
            for ev in guard.events.iter().rev().take(15).rev() {
                out.push_str(&format!("- [{}] {}: {}\n", ev.level, ev.source, ev.message));
            }
        }
        if let Some(rep) = guard.repairs.get(canonical_id)
            && let Some(ref diff) = rep.patch_diff
        {
            out.push_str(&format!("\n## Patch Diff\n```diff\n{diff}\n```\n"));
        }
        out
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_repair_pipeline(
    canonical_id: String,
    subject: CalloutSubject,
    diagnosis: Diagnosis,
    routing: RoutingMode,
    user_notes: Option<String>,
    backend: Arc<dyn CouncilBackend>,
    policy: RepairPolicy,
    store: Arc<RwLock<RuntimeStore>>,
    cancel_rx: tokio::sync::watch::Receiver<bool>,
) {
    let update = |f: &dyn Fn(&mut RepairProgress)| {
        let mut guard = store.write().unwrap_or_else(|e| e.into_inner());
        if let Some(rep) = guard.repairs.get_mut(&canonical_id) {
            f(rep);
        }
    };

    if !diagnosis.can_fix {
        update(&|r| {
            r.phase = RepairPhase::Failed;
            r.error = Some(
                Error::PolicyViolation("diagnosis does not authorize a code fix".into())
                    .to_string(),
            );
        });
        return;
    }

    if !policy.workspace_root.is_dir() {
        update(&|r| {
            r.phase = RepairPhase::Failed;
            r.error = Some(
                Error::WorkspaceNotFound(policy.workspace_root.display().to_string()).to_string(),
            );
        });
        return;
    }

    if *cancel_rx.borrow() {
        update(&|r| {
            r.phase = RepairPhase::Failed;
            r.error = Some(Error::Canceled.to_string());
        });
        return;
    }

    update(&|r| {
        r.phase = RepairPhase::PatchingSource;
        r.status_line = "Step 2/4 · Applying minimal source patch…".into();
    });

    // Isolated staging: git worktree for git repos, or private 0o700 workspace copy for non-git repos.
    let mut isolation_guard: Option<IsolationGuard> = None;
    let patch_root = if policy.isolated_worktree {
        let setup_res = if policy.workspace_root.join(".git").exists() {
            WorktreeGuard::create(&policy.workspace_root).map(IsolationGuard::Worktree)
        } else {
            StagingDirGuard::copy_workspace(&policy.workspace_root).map(IsolationGuard::StagingCopy)
        };
        match setup_res {
            Ok(guard) => {
                let p = guard.path().to_path_buf();
                isolation_guard = Some(guard);
                p
            }
            Err(e) => {
                update(&|r| {
                    r.phase = RepairPhase::Failed;
                    r.error = Some(format!("isolated staging setup failed: {e}"));
                });
                return;
            }
        }
    } else {
        policy.workspace_root.clone()
    };

    let before_mtimes = snapshot_file_mtimes(&patch_root);
    let before_fps = snapshot_file_fingerprints(&patch_root);
    let before_bytes = snapshot_file_bytes(&patch_root);
    let before_git = snapshot_git_sensitive(&patch_root);

    let patch_res = backend
        .apply_patch(PatchRequest {
            workspace_root: patch_root.clone(),
            subject,
            diagnosis,
            routing,
            user_notes,
        })
        .await;

    let outcome = match patch_res {
        Ok(o) => o,
        Err(e) => {
            update(&|r| {
                r.phase = RepairPhase::Failed;
                r.error = Some(e.to_string());
            });
            return;
        }
    };

    if *cancel_rx.borrow() {
        update(&|r| {
            r.phase = RepairPhase::Failed;
            r.error = Some(Error::Canceled.to_string());
        });
        return;
    }

    let after_fps = snapshot_file_fingerprints(&patch_root);
    let after_git = snapshot_git_sensitive(&patch_root);
    if !diff_fingerprints(&before_git, &after_git).is_empty() {
        update(&|r| {
            r.phase = RepairPhase::Failed;
            r.error = Some(
                Error::PolicyViolation("blocked modification to .git/config or .git/hooks".into())
                    .to_string(),
            );
        });
        return;
    }

    let mut touched = diff_fingerprints(&before_fps, &after_fps);
    for f in &outcome.files_modified {
        if !f.trim().is_empty() && !touched.contains(f) {
            touched.push(f.clone());
        }
    }

    if let Err(e) = enforce_extension_policy(
        &patch_root,
        &before_mtimes,
        &touched,
        &policy.allowed_extensions,
    ) {
        update(&|r| {
            r.phase = RepairPhase::Failed;
            r.files_modified = touched.clone();
            r.error = Some(e.to_string());
        });
        return;
    }

    let (patch_diff, full_diff, diff_truncated) =
        compute_patch_diff_with_full(&patch_root, &before_bytes, &touched);
    let patch_sha256 = match compute_staged_patch_digest(&patch_root, &touched) {
        Ok(d) => d,
        Err(e) => {
            update(&|r| {
                r.phase = RepairPhase::Failed;
                r.files_modified = touched.clone();
                r.error = Some(e.to_string());
            });
            return;
        }
    };
    let mut security_warnings = scan_diff_security_warnings(&touched, full_diff.as_deref());
    if diff_truncated {
        security_warnings.push(
            "patch diff exceeded 24 KiB preview limit — inspect full staged worktree before approving"
                .to_owned(),
        );
    }

    let staged = StagedRepair {
        patch_root,
        isolation_guard,
        touched: touched.clone(),
        patch_diff: patch_diff.clone(),
        patch_sha256: patch_sha256.clone(),
        before_bytes,
        outcome,
        policy: policy.clone(),
        cancel_rx,
    };

    if policy.require_diff_approval {
        let mut guard = store.write().unwrap_or_else(|e| e.into_inner());
        guard.staged.insert(canonical_id.clone(), staged);
        if let Some(rep) = guard.repairs.get_mut(&canonical_id) {
            rep.phase = RepairPhase::AwaitingDiffApproval;
            rep.files_modified = touched;
            rep.patch_diff = patch_diff;
            rep.patch_sha256 = Some(patch_sha256);
            rep.security_warnings = security_warnings;
            rep.status_line =
                "Step 2/4 · Patch staged — inspect diff and approve before running tests/build."
                    .into();
        }
        return;
    }

    finalize_repair_execution(canonical_id, staged, store).await;
}

async fn finalize_repair_execution(
    canonical_id: String,
    mut staged: StagedRepair,
    store: Arc<RwLock<RuntimeStore>>,
) {
    let update = |f: &dyn Fn(&mut RepairProgress)| {
        let mut guard = store.write().unwrap_or_else(|e| e.into_inner());
        if let Some(rep) = guard.repairs.get_mut(&canonical_id) {
            f(rep);
        }
    };

    if *staged.cancel_rx.borrow() {
        update(&|r| {
            r.phase = RepairPhase::Failed;
            r.error = Some(Error::Canceled.to_string());
        });
        return;
    }

    match compute_staged_patch_digest(&staged.patch_root, &staged.touched) {
        Ok(live_digest) if ct_eq(live_digest.as_bytes(), staged.patch_sha256.as_bytes()) => {}
        Ok(_) => {
            update(&|r| {
                r.phase = RepairPhase::Failed;
                r.error = Some(
                    Error::PolicyViolation(
                        "TOCTOU protection: staged patch files changed on disk after approval"
                            .into(),
                    )
                    .to_string(),
                );
            });
            return;
        }
        Err(e) => {
            update(&|r| {
                r.phase = RepairPhase::Failed;
                r.error = Some(e.to_string());
            });
            return;
        }
    }

    let policy = &staged.policy;
    let mut verified = false;
    if policy.execute_cargo && policy.verify_tests {
        update(&|r| {
            r.phase = RepairPhase::TestingAndBuilding;
            r.files_modified = staged.touched.clone();
            r.patch_diff = staged.patch_diff.clone();
            r.status_line = "Step 3/4 · Running verification test gate…".into();
        });
        let verify_res = if let Some(ref argv) = policy.verify_cmd {
            run_verify_or_build_argv(&staged.patch_root, argv)
                .await
                .map(|_| ())
        } else {
            run_cargo(&staged.patch_root, &policy.test_args).await
        };
        if let Err(e) = verify_res {
            update(&|r| {
                r.phase = RepairPhase::Failed;
                r.error = Some(e.to_string());
            });
            return;
        }
        verified = true;
    } else if !policy.verify_tests {
        verified = true;
    }

    if staged.isolation_guard.is_some() && policy.execute_cargo && policy.verify_tests {
        match compute_staged_patch_digest(&staged.patch_root, &staged.touched) {
            Ok(post_verify_digest)
                if ct_eq(
                    post_verify_digest.as_bytes(),
                    staged.patch_sha256.as_bytes(),
                ) => {}
            Ok(_) => {
                update(&|r| {
                    r.phase = RepairPhase::Failed;
                    r.error = Some(
                        Error::PolicyViolation(
                            "TOCTOU protection: verification mutated staged source files after approval"
                                .into(),
                        )
                        .to_string(),
                    );
                });
                return;
            }
            Err(e) => {
                update(&|r| {
                    r.phase = RepairPhase::Failed;
                    r.error = Some(e.to_string());
                });
                return;
            }
        }
    }

    // Build byte-exact backup in the target workspace BEFORE copying verified staged changes.
    let mut backup = PrePatchBackup {
        workspace_root: policy.workspace_root.clone(),
        existed: BTreeMap::new(),
        created: Vec::new(),
    };
    if staged.isolation_guard.is_some() {
        let Ok(canon_live_root) = fs::canonicalize(&policy.workspace_root) else {
            update(&|r| {
                r.phase = RepairPhase::Failed;
                r.error = Some("cannot canonicalize live workspace root".into());
            });
            return;
        };
        let Ok(canon_patch_root) = fs::canonicalize(&staged.patch_root) else {
            update(&|r| {
                r.phase = RepairPhase::Failed;
                r.error = Some("cannot canonicalize staged patch root".into());
            });
            return;
        };

        for rel_str in &staged.touched {
            let rel = PathBuf::from(rel_str);
            if path_has_symlink_component(&policy.workspace_root, &rel)
                || path_has_symlink_component(&staged.patch_root, &rel)
            {
                update(&|r| {
                    r.phase = RepairPhase::Failed;
                    r.error = Some(
                        Error::PolicyViolation(format!(
                            "blocked symlink during promote: `{rel_str}`"
                        ))
                        .to_string(),
                    );
                });
                return;
            }
            let live_path = policy.workspace_root.join(&rel);
            let wt_path = staged.patch_root.join(&rel);
            if !canonical_path_within_root(&canon_live_root, &live_path)
                || !canonical_path_within_root(&canon_patch_root, &wt_path)
            {
                update(&|r| {
                    r.phase = RepairPhase::Failed;
                    r.error = Some(
                        Error::PolicyViolation(format!(
                            "blocked path escape during promote: `{rel_str}`"
                        ))
                        .to_string(),
                    );
                });
                return;
            }
            if live_path.is_file() {
                if let Ok(bytes) = fs::read(&live_path) {
                    backup.existed.insert(rel.clone(), bytes);
                }
            } else {
                backup.created.push(rel.clone());
            }
            if wt_path.is_file() {
                if let Some(parent) = live_path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = fs::copy(&wt_path, &live_path);
            } else if live_path.is_file() {
                let _ = fs::remove_file(&live_path);
            }
        }
        drop(staged.isolation_guard.take());
    } else {
        for rel_str in &staged.touched {
            let rel = PathBuf::from(rel_str);
            if let Some(orig) = staged.before_bytes.get(&rel) {
                backup.existed.insert(rel, orig.clone());
            } else if policy.workspace_root.join(&rel).is_file() {
                backup.created.push(rel);
            }
        }
    }

    let can_revert = !backup.existed.is_empty() || !backup.created.is_empty();
    if can_revert {
        let mut guard = store.write().unwrap_or_else(|e| e.into_inner());
        guard.backups.insert(canonical_id.clone(), backup);
    }

    if policy.execute_cargo && policy.build_release {
        update(&|r| {
            r.phase = RepairPhase::TestingAndBuilding;
            r.files_modified = staged.touched.clone();
            r.patch_diff = staged.patch_diff.clone();
            r.can_revert = can_revert;
            r.status_line = "Step 3/4 · Building release artifact…".into();
        });
        let build_res = if let Some(ref argv) = policy.build_cmd {
            run_verify_or_build_argv(&policy.workspace_root, argv)
                .await
                .map(|_| ())
        } else {
            run_cargo(&policy.workspace_root, &policy.build_args).await
        };
        if let Err(e) = build_res {
            update(&|r| {
                r.phase = RepairPhase::Failed;
                r.error = Some(e.to_string());
            });
            return;
        }
    }

    if let Some(ref bundle) = policy.macos_bundle
        && policy.execute_cargo
    {
        update(&|r| {
            r.phase = RepairPhase::SigningAndInstalling;
            r.status_line = "Step 4/4 · Installing (`rm -f` + `cp`) & codesigning bundle…".into();
        });
        let built_bin = bundle.resolve_built_binary(&policy.workspace_root);
        if let Err(e) =
            install_and_codesign_binary(&built_bin, &bundle.bundle_binary, &bundle.app_bundle)
        {
            update(&|r| {
                r.phase = RepairPhase::Failed;
                r.error = Some(e.to_string());
            });
            return;
        }
    }

    let will_relaunch = policy.auto_relaunch && staged.outcome.requires_relaunch;
    update(&|r| {
        r.phase = if will_relaunch {
            RepairPhase::Relaunching
        } else {
            RepairPhase::Completed
        };
        r.summary = Some(staged.outcome.summary.clone());
        r.files_modified = staged.touched.clone();
        r.patch_diff = staged.patch_diff.clone();
        r.patch_sha256 = Some(staged.patch_sha256.clone());
        r.verified = verified;
        r.can_revert = can_revert;
        r.verification_note = (!staged.outcome.verification_note.is_empty())
            .then(|| staged.outcome.verification_note.clone());
        r.relaunch_scheduled = will_relaunch;
        r.status_line = if will_relaunch {
            "Verified & signed — relaunching mid-flight…".into()
        } else {
            "Repair complete & verified.".into()
        };
    });

    {
        let mut guard = store.write().unwrap_or_else(|e| e.into_inner());
        guard.controls.remove(&canonical_id);
    }

    if will_relaunch {
        tokio::time::sleep(Duration::from_millis(900)).await;
        if let Some(ref argv) = policy.relaunch_cmd
            && !argv.is_empty()
        {
            let _ = std::process::Command::new(&argv[0])
                .args(&argv[1..])
                .current_dir(&policy.workspace_root)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
            std::process::exit(0);
        }
        let bundle_path = policy.macos_bundle.as_ref().map(|b| b.app_bundle.as_path());
        if relaunch_current_app(bundle_path).is_ok() {
            std::process::exit(0);
        }
    }
}

enum IsolationGuard {
    Worktree(WorktreeGuard),
    StagingCopy(StagingDirGuard),
}

impl IsolationGuard {
    fn path(&self) -> &Path {
        match self {
            Self::Worktree(w) => &w.path,
            Self::StagingCopy(s) => &s.path,
        }
    }
}

struct WorktreeGuard {
    workspace_root: PathBuf,
    parent_dir: PathBuf,
    path: PathBuf,
}

impl WorktreeGuard {
    fn create(workspace_root: &Path) -> Result<Self> {
        let parent_dir = create_private_dir_unique(&std::env::temp_dir(), "wt")?;
        let dir = parent_dir.join("worktree");
        let out = safe_git_command(workspace_root)
            .args(["worktree", "add", "--detach"])
            .arg(&dir)
            .arg("HEAD")
            .output()?;
        if !out.status.success() {
            let _ = fs::remove_dir_all(&parent_dir);
            return Err(Error::CommandFailed {
                cmd: "git worktree add".into(),
                code: out.status.code().unwrap_or(-1),
                stderr: sanitize_text(&String::from_utf8_lossy(&out.stderr), 300),
            });
        }
        Ok(Self {
            workspace_root: workspace_root.to_path_buf(),
            parent_dir,
            path: dir,
        })
    }
}

impl Drop for WorktreeGuard {
    fn drop(&mut self) {
        let _ = safe_git_command(&self.workspace_root)
            .args(["worktree", "remove", "--force"])
            .arg(&self.path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = fs::remove_dir_all(&self.parent_dir);
    }
}

struct StagingDirGuard {
    path: PathBuf,
}

impl StagingDirGuard {
    fn copy_workspace(workspace_root: &Path) -> Result<Self> {
        let dir = create_private_dir_unique(&std::env::temp_dir(), "stage")?;
        copy_dir_filtered(workspace_root, &dir)?;
        Ok(Self { path: dir })
    }
}

impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn copy_dir_filtered(src: &Path, dst: &Path) -> Result<()> {
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == "target" || name_str == ".git" || name_str == "node_modules" {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst.join(&name);
        if ft.is_dir() {
            fs::create_dir_all(&dst_path)?;
            copy_dir_filtered(&src_path, &dst_path)?;
        } else if ft.is_file() {
            fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

fn snapshot_file_bytes(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    const MAX_BACKUP_FILE_BYTES: u64 = 2 * 1024 * 1024;
    let mut map = BTreeMap::new();
    let fps = snapshot_file_fingerprints(root);
    for (rel, (_, len)) in fps {
        let full = root.join(&rel);
        if len <= MAX_BACKUP_FILE_BYTES
            && let Ok(meta) = fs::symlink_metadata(&full)
            && !meta.file_type().is_symlink()
            && meta.is_file()
            && let Ok(bytes) = fs::read(&full)
        {
            map.insert(rel, bytes);
        }
    }
    map
}

fn compute_patch_diff_with_full(
    root: &Path,
    before_bytes: &BTreeMap<PathBuf, Vec<u8>>,
    touched: &[String],
) -> (Option<String>, Option<String>, bool) {
    if touched.is_empty() {
        return (None, None, false);
    }
    let mut chunks = Vec::new();
    for rel_str in touched {
        let rel = Path::new(rel_str);
        let old_text = before_bytes
            .get(rel)
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_default();
        let new_text = fs::read(root.join(rel))
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default();
        if old_text == new_text {
            continue;
        }
        let mut section = format!("--- a/{rel_str}\n+++ b/{rel_str}\n");
        let old_lines: Vec<&str> = old_text.lines().collect();
        let new_lines: Vec<&str> = new_text.lines().collect();
        let max_len = old_lines.len().max(new_lines.len());
        for i in 0..max_len {
            match (old_lines.get(i), new_lines.get(i)) {
                (Some(a), Some(b)) if a == b => {}
                (Some(a), Some(b)) => {
                    section.push_str(&format!("-{a}\n+{b}\n"));
                }
                (Some(a), None) => section.push_str(&format!("-{a}\n")),
                (None, Some(b)) => section.push_str(&format!("+{b}\n")),
                (None, None) => {}
            }
        }
        chunks.push(section);
    }
    if chunks.is_empty() {
        (None, None, false)
    } else {
        let joined = chunks.join("\n");
        let truncated = joined.chars().count() > 24_000;
        let display = sanitize_text(&joined, 24_000);
        let full = sanitize_text(&joined, usize::MAX);
        (Some(display), Some(full), truncated)
    }
}

async fn run_verify_or_build_argv(workspace_root: &Path, argv: &[String]) -> Result<String> {
    if argv.is_empty() {
        return Err(Error::Config("empty command argv".into()));
    }
    let bin = PathBuf::from(&argv[0]);
    let rest: Vec<OsString> = argv[1..].iter().map(OsString::from).collect();
    let cmd = confined_build_command(&bin, workspace_root, &rest);
    let (code, stdout, stderr) = run_command_captured(cmd, None, Duration::from_secs(300)).await?;
    if code == 0 {
        Ok(stdout)
    } else {
        Err(Error::CommandFailed {
            cmd: shell_quote_argv(argv),
            code,
            stderr: sanitize_text(&stderr, 600),
        })
    }
}

fn run_argv_command_sync(workspace_root: &Path, argv: &[String]) -> Result<String> {
    if argv.is_empty() {
        return Err(Error::Config("empty command argv".into()));
    }
    let bin = PathBuf::from(&argv[0]);
    let mut cmd = scrubbed_build_command(&bin, workspace_root).into_std();
    cmd.args(&argv[1..]);
    cmd.stdin(Stdio::null());
    let output = cmd.output()?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err(Error::CommandFailed {
            cmd: shell_quote_argv(argv),
            code: output.status.code().unwrap_or(-1),
            stderr: sanitize_text(&String::from_utf8_lossy(&output.stderr), 600),
        })
    }
}

async fn run_argv_command(workspace_root: &Path, argv: &[String]) -> Result<String> {
    if argv.is_empty() {
        return Err(Error::Config("empty command argv".into()));
    }
    let bin = PathBuf::from(&argv[0]);
    let mut cmd = scrubbed_build_command(&bin, workspace_root);
    cmd.args(&argv[1..]);
    let (code, stdout, stderr) = run_command_captured(cmd, None, Duration::from_secs(300)).await?;
    if code == 0 {
        Ok(stdout)
    } else {
        Err(Error::CommandFailed {
            cmd: shell_quote_argv(argv),
            code,
            stderr: sanitize_text(&stderr, 600),
        })
    }
}

async fn run_cargo(workspace_root: &Path, args: &[String]) -> Result<()> {
    let cargo = PathBuf::from("cargo");
    let os_args: Vec<OsString> = args.iter().map(OsString::from).collect();
    let cmd = confined_build_command(&cargo, workspace_root, &os_args);
    let (code, _, stderr) = run_command_captured(cmd, None, Duration::from_secs(300)).await?;
    if code == 0 {
        Ok(())
    } else {
        let mut full = Vec::with_capacity(args.len() + 1);
        full.push("cargo".to_owned());
        full.extend(args.iter().cloned());
        Err(Error::CommandFailed {
            cmd: shell_quote_argv(&full),
            code,
            stderr: sanitize_text(&stderr, 600),
        })
    }
}

/// Current UNIX epoch timestamp in milliseconds.
#[must_use]
pub fn now_ms() -> u64 {
    Utc::now().timestamp_millis().max(0) as u64
}
