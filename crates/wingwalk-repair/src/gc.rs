#![forbid(unsafe_code)]

//! Startup orphan-worktree & expired backup journal garbage collector.
//!
//! Safely prunes dead-PID `.git/worktrees/wingwalk-*` entries and expired backup journals
//! on boot while guaranteeing live-PID worktrees, user worktrees, and non-expired backups
//! are NEVER touched.

use crate::error::Result;
use crate::journal::BackupManifest;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use wingwalk_core::Clock;

/// Default backup journal retention TTL: 7 days.
pub const DEFAULT_BACKUP_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// Metadata marker written inside Wingwalk-managed worktrees so startup GC can distinguish
/// dead-PID orphans from active sessions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorktreeOwnerMarker {
    pub pid: u32,
    pub created_at_ms: u64,
    pub workspace_root: PathBuf,
}

/// Filename of the owner metadata marker placed inside a Wingwalk-owned git worktree admin dir
/// (`.git/worktrees/wingwalk-*/.wingwalk-owner.json`) or working dir.
pub const WORKTREE_OWNER_FILE: &str = ".wingwalk-owner.json";

/// Summary report returned by [`gc_orphaned_worktrees_and_backups`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GcReport {
    pub pruned_worktrees: Vec<String>,
    pub skipped_live_worktrees: Vec<String>,
    pub pruned_backups: Vec<String>,
    pub skipped_active_backups: Vec<String>,
}

/// Trait abstracting OS PID liveness checks (zero `unsafe` code; injectable for unit tests).
pub trait ProcessLiveness: Send + Sync {
    /// Returns `true` if process `pid` is currently alive on this host.
    fn is_pid_alive(&self, pid: u32) -> bool;
}

/// Production OS liveness checker using safe `/bin/kill -0 <pid>` on Unix.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemProcessLiveness;

impl ProcessLiveness for SystemProcessLiveness {
    fn is_pid_alive(&self, pid: u32) -> bool {
        if pid == 0 {
            return false;
        }
        if pid == std::process::id() {
            return true;
        }
        #[cfg(unix)]
        {
            Command::new("/bin/kill")
                .args(["-0", &pid.to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        }
        #[cfg(not(unix))]
        {
            let _ = pid;
            true
        }
    }
}

/// Extracts owner PID either from `.wingwalk-owner.json` inside `wt_admin_dir` (or its linked
/// working directory) OR from a `wingwalk-wt-<pid>-*` / `wingwalk-<pid>-*` naming pattern.
fn resolve_worktree_owner_pid(wt_admin_dir: &Path, worktree_path: Option<&Path>) -> Option<u32> {
    for candidate_dir in [Some(wt_admin_dir), worktree_path].into_iter().flatten() {
        let marker_path = candidate_dir.join(WORKTREE_OWNER_FILE);
        if let Ok(raw) = fs::read_to_string(&marker_path)
            && let Ok(marker) = serde_json::from_str::<WorktreeOwnerMarker>(&raw)
        {
            return Some(marker.pid);
        }
    }
    let name = wt_admin_dir.file_name()?.to_str()?;
    parse_pid_from_wingwalk_name(name)
}

fn parse_pid_from_wingwalk_name(name: &str) -> Option<u32> {
    let rest = name
        .strip_prefix("wingwalk-wt-")
        .or_else(|| name.strip_prefix("wingwalk-"))?;
    let first_seg = rest.split('-').next()?;
    first_seg.parse::<u32>().ok()
}

fn path_has_wingwalk_wt_component(path: &Path) -> bool {
    path.components().any(|c| {
        matches!(
            c,
            std::path::Component::Normal(seg)
                if seg.to_str().is_some_and(|s| s.starts_with("wingwalk-wt-"))
        )
    })
}

fn resolve_git_worktrees_dir(workspace_root: &Path) -> Option<PathBuf> {
    let dot_git = workspace_root.join(".git");
    if dot_git.is_dir() {
        let wt_dir = dot_git.join("worktrees");
        return wt_dir.is_dir().then_some(wt_dir);
    }
    if dot_git.is_file()
        && let Ok(raw) = fs::read_to_string(&dot_git)
        && let Some(rest) = raw
            .lines()
            .find_map(|l| l.trim().strip_prefix("gitdir:"))
            .map(str::trim)
    {
        let resolved = if Path::new(rest).is_absolute() {
            PathBuf::from(rest)
        } else {
            workspace_root.join(rest)
        };
        let commondir = resolved.join("commondir");
        if let Ok(c) = fs::read_to_string(&commondir) {
            let common = resolved.join(c.trim());
            let wt_dir = common.join("worktrees");
            if wt_dir.is_dir() {
                return Some(wt_dir);
            }
        }
    }
    None
}

/// Safely prunes dead-PID `.git/worktrees/wingwalk-*` worktrees, prunable legacy v1
/// `wingwalk-wt-*` worktrees whose checkout directories no longer exist, and expired backup
/// journals under `journal_state_dir/backups/*` on startup.
///
/// Safety invariants:
/// - NEVER touches non-`wingwalk-*` git worktrees.
/// - NEVER touches worktrees whose owner PID is still alive.
/// - NEVER deletes an existing checkout directory whose owner PID cannot be verified dead.
/// - NEVER deletes backups younger than `backup_ttl_ms` or owned by a live PID other than expired.
pub fn gc_orphaned_worktrees_and_backups(
    workspace_root: &Path,
    journal_state_dir: &Path,
    backup_ttl_ms: u64,
    clock: &dyn Clock,
    liveness: &dyn ProcessLiveness,
) -> Result<GcReport> {
    let mut report = GcReport::default();

    // 1. Prune dead-PID `.git/worktrees/wingwalk-*` entries and prunable legacy `wingwalk-wt-*` entries.
    if let Some(wt_root) = resolve_git_worktrees_dir(workspace_root)
        && let Ok(entries) = fs::read_dir(&wt_root)
    {
        for entry in entries.flatten() {
            let admin_dir = entry.path();
            if !admin_dir.is_dir() {
                continue;
            }
            let Some(name) = admin_dir.file_name().and_then(|s| s.to_str()) else {
                continue;
            };

            // Read linked checkout path from `.git/worktrees/<name>/gitdir` (points to `<wt>/.git`).
            // Legacy v1 created checkouts at `<tmp>/wingwalk-wt-<hex>/worktree`, so git named the
            // admin entry `worktree`, `worktree1`, `worktree2`, etc. instead of `wingwalk-*`.
            let linked_wt_dir = fs::read_to_string(admin_dir.join("gitdir"))
                .ok()
                .map(|raw| raw.trim().to_owned())
                .filter(|raw| !raw.is_empty())
                .map(|raw| {
                    let p = PathBuf::from(raw);
                    if p.is_absolute() {
                        p
                    } else {
                        admin_dir.join(p)
                    }
                })
                .and_then(|p| p.parent().map(Path::to_path_buf));

            let is_wingwalk_admin = name.starts_with("wingwalk-");
            let has_legacy_wingwalk_wt_gitdir = linked_wt_dir
                .as_ref()
                .is_some_and(|d| path_has_wingwalk_wt_component(d));
            if !is_wingwalk_admin && !has_legacy_wingwalk_wt_gitdir {
                continue;
            }

            match resolve_worktree_owner_pid(&admin_dir, linked_wt_dir.as_deref()) {
                Some(owner_pid) => {
                    if liveness.is_pid_alive(owner_pid) {
                        report.skipped_live_worktrees.push(name.to_owned());
                        continue;
                    }

                    // Owner PID is confirmed dead: remove detached checkout dir (if distinct from primary
                    // workspace) and remove the worktree admin entry.
                    if let Some(ref wt_dir) = linked_wt_dir {
                        let canon_ws = fs::canonicalize(workspace_root)
                            .unwrap_or_else(|_| workspace_root.to_path_buf());
                        let canon_wt = fs::canonicalize(wt_dir).unwrap_or_else(|_| wt_dir.clone());
                        if canon_wt != canon_ws && wt_dir.exists() {
                            let _ = fs::remove_dir_all(wt_dir);
                        }
                    }
                    if fs::remove_dir_all(&admin_dir).is_ok() {
                        report.pruned_worktrees.push(name.to_owned());
                    }
                }
                None => {
                    // Legacy v1 `wingwalk-wt-*` worktrees did not record a v2 owner PID marker.
                    // When unlocked and already prunable (target checkout directory is missing or
                    // `gitdir` is absent/broken), safely prune the stale admin entry; otherwise
                    // fail-closed and leave existing checkouts untouched.
                    let is_legacy_prunable = (name.starts_with("wingwalk-wt-")
                        || has_legacy_wingwalk_wt_gitdir)
                        && !admin_dir.join("locked").exists()
                        && linked_wt_dir.as_ref().is_none_or(|d| !d.exists());
                    if is_legacy_prunable {
                        if fs::remove_dir_all(&admin_dir).is_ok() {
                            report.pruned_worktrees.push(name.to_owned());
                        }
                    } else {
                        report.skipped_live_worktrees.push(name.to_owned());
                    }
                }
            }
        }
    }

    // 2. Prune expired backup directories in `<journal_state_dir>/backups/*`.
    let backups_dir = journal_state_dir.join("backups");
    let now_ms = clock.now_ms();
    if backups_dir.is_dir()
        && let Ok(entries) = fs::read_dir(&backups_dir)
    {
        for entry in entries.flatten() {
            let dir = entry.path();
            if !dir.is_dir() {
                continue;
            }
            let Some(name) = dir.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let manifest_path = dir.join("manifest.json");
            let Ok(raw) = fs::read_to_string(&manifest_path) else {
                // Corrupt/incomplete directory with no manifest: skip unless strictly safe.
                report.skipped_active_backups.push(name.to_owned());
                continue;
            };
            let Ok(manifest) = serde_json::from_str::<BackupManifest>(&raw) else {
                report.skipped_active_backups.push(name.to_owned());
                continue;
            };
            let age_ms = now_ms.saturating_sub(manifest.created_at_ms);
            if age_ms >= backup_ttl_ms && !liveness.is_pid_alive(manifest.owner_pid) {
                if fs::remove_dir_all(&dir).is_ok() {
                    report.pruned_backups.push(manifest.backup_id);
                }
            } else {
                report.skipped_active_backups.push(manifest.backup_id);
            }
        }
    }

    report.pruned_worktrees.sort();
    report.skipped_live_worktrees.sort();
    report.pruned_backups.sort();
    report.skipped_active_backups.sort();
    Ok(report)
}
