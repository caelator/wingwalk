#![forbid(unsafe_code)]

//! Startup orphan-worktree & expired backup journal garbage collector.
//!
//! Safely prunes dead-PID `.git/worktrees/wingwalk-*` entries and expired backup journals
//! on boot while guaranteeing live-PID worktrees, user worktrees, and non-expired backups
//! are NEVER touched.

use crate::error::{RepairError, Result};
use crate::journal::BackupManifest;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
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
/// (`.git/worktrees/wingwalk-*/.wingwalk-owner.json`).
pub const WORKTREE_OWNER_FILE: &str = ".wingwalk-owner.json";

/// Summary report returned by [`gc_orphaned_worktrees_and_backups`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GcReport {
    pub pruned_worktrees: Vec<String>,
    pub skipped_live_worktrees: Vec<String>,
    pub pruned_backups: Vec<String>,
    pub pruned_sandboxes: usize,
    pub skipped_active_backups: Vec<String>,
}

/// Trait abstracting OS PID liveness checks (zero `unsafe` code; injectable for unit tests).
pub trait ProcessLiveness: Send + Sync {
    /// Returns `true` if process `pid` is currently alive on this host.
    fn is_pid_alive(&self, pid: u32) -> bool;
}

/// Only a definite "no such process" result makes an owner eligible for cleanup.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemProcessLiveness;

impl ProcessLiveness for SystemProcessLiveness {
    fn is_pid_alive(&self, pid: u32) -> bool {
        #[cfg(unix)]
        {
            use rustix::process::{Pid, test_kill_process};
            let Some(pid) = i32::try_from(pid).ok().and_then(Pid::from_raw) else {
                return true;
            };
            test_kill_process(pid) != Err(rustix::io::Errno::SRCH)
        }
        #[cfg(not(unix))]
        {
            let _ = pid;
            true
        }
    }
}

/// Hold a shared directory lease to keep a pending job's recovery evidence
/// available through startup cleanup. Releasing the file releases the lease.
pub fn preserve_backup(dir: &Path) -> Result<fs::File> {
    backup_lease(dir, false)
}

/// Recovered undo records can outlive the PID that wrote the backup.
/// Keep the lease on the directory as the manifest is replaced during undo.
pub(crate) fn backup_lease(dir: &Path, exclusive: bool) -> Result<fs::File> {
    #[cfg(unix)]
    {
        use rustix::fs::{FlockOperation, OFlags, flock};
        use std::os::unix::fs::OpenOptionsExt;
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags((OFlags::DIRECTORY | OFlags::NOFOLLOW).bits() as i32)
            .open(dir)?;
        let operation = if exclusive {
            FlockOperation::NonBlockingLockExclusive
        } else {
            FlockOperation::NonBlockingLockShared
        };
        flock(&file, operation).map_err(std::io::Error::from)?;
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        let _ = (dir, exclusive);
        Err(RepairError::PolicyViolation(
            "backup leases unavailable".into(),
        ))
    }
}

fn read_metadata_file(path: &Path, limit: u64) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > limit {
        return None;
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use rustix::fs::OFlags;
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags((OFlags::NONBLOCK | OFlags::NOFOLLOW).bits() as i32);
    }
    let file = options.open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut value = String::new();
    file.take(limit + 1).read_to_string(&mut value).ok()?;
    (value.len() as u64 <= limit).then_some(value)
}

fn linked_admin_matches(checkout: &Path, admin: &Path) -> bool {
    read_metadata_file(&checkout.join(".git"), 16 * 1024)
        .and_then(|raw| {
            raw.trim()
                .strip_prefix("gitdir:")
                .map(|p| checkout.join(p.trim()))
        })
        .and_then(|p| fs::canonicalize(p).ok())
        .is_some_and(|p| p == admin)
}

fn parse_pid_from_wingwalk_name(name: &str) -> Option<u32> {
    let rest = name
        .strip_prefix("wingwalk-wt-")
        .or_else(|| name.strip_prefix("wingwalk-"))?;
    let first_seg = rest.split('-').next()?;
    first_seg.parse::<u32>().ok()
}

/// Checks that `candidate` is a non-symlink directory strictly inside canonical `allowed_root`
/// (never `allowed_root` itself, never `canon_ws`, never an ancestor of `canon_ws` like `/` or
/// `$HOME`, and never nested inside `canon_ws`).
fn is_safe_temp_worktree_dir(
    candidate: &Path,
    canon_tmp: &Path,
    canon_ws: &Path,
) -> Option<PathBuf> {
    let meta = fs::symlink_metadata(candidate).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return None;
    }
    let canon_wt = fs::canonicalize(candidate).ok()?;
    if canon_wt == *canon_tmp || !canon_wt.starts_with(canon_tmp) {
        return None;
    }
    if canon_wt == *canon_ws || canon_ws.starts_with(&canon_wt) || canon_wt.starts_with(canon_ws) {
        return None;
    }
    Some(canon_wt)
}

fn dir_mtime_ms(path: &Path) -> Option<u64> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return None;
    }
    let modified = meta.modified().ok()?;
    let dur = modified.duration_since(std::time::UNIX_EPOCH).ok()?;
    u64::try_from(dur.as_millis()).ok()
}

fn is_legacy_worktree(path: &Path) -> bool {
    path.file_name().is_some_and(|name| name == "worktree")
        && path
            .parent()
            .and_then(Path::file_name)
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.starts_with("wingwalk-wt-"))
}

pub(crate) fn resolve_git_worktrees_dir(workspace_root: &Path) -> Option<PathBuf> {
    let dot_git = workspace_root.join(".git");
    if fs::symlink_metadata(&dot_git).is_ok_and(|m| m.is_dir()) {
        let wt_dir = dot_git.join("worktrees");
        return fs::symlink_metadata(&wt_dir)
            .is_ok_and(|m| m.is_dir())
            .then_some(wt_dir);
    }
    if let Some(raw) = read_metadata_file(&dot_git, 16 * 1024)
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
        if let Some(c) = read_metadata_file(&commondir, 16 * 1024) {
            let common = resolved.join(c.trim());
            let wt_dir = common.join("worktrees");
            if fs::symlink_metadata(&wt_dir).is_ok_and(|m| m.is_dir())
                && fs::canonicalize(&resolved).ok()?.parent()
                    == Some(fs::canonicalize(&wt_dir).ok()?.as_path())
            {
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
/// - NEVER deletes recent, active, unresolved or unrecognized backups.
pub fn gc_orphaned_worktrees_and_backups(
    workspace_root: &Path,
    journal_state_dir: &Path,
    backup_ttl_ms: u64,
    clock: &dyn Clock,
    liveness: &dyn ProcessLiveness,
) -> Result<GcReport> {
    let _transaction = match fs::symlink_metadata(journal_state_dir) {
        Ok(meta) if meta.is_dir() => Some(crate::journal::transaction_lock(journal_state_dir)?),
        Ok(_) => {
            return Err(RepairError::PolicyViolation(
                "invalid journal directory".into(),
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    let mut report = GcReport::default();

    // 1. Prune dead-PID `.git/worktrees/wingwalk-*` entries and prunable legacy `wingwalk-wt-*` entries.
    let canon_ws = fs::canonicalize(workspace_root).ok();
    let canon_tmp = fs::canonicalize(std::env::temp_dir()).ok();
    if let Some(wt_root) = resolve_git_worktrees_dir(workspace_root)
        && let Ok(canon_wt_root) = fs::canonicalize(&wt_root)
        && let Ok(entries) = fs::read_dir(&wt_root)
    {
        for entry in entries.flatten() {
            let admin_dir = entry.path();
            let Ok(admin_meta) = fs::symlink_metadata(&admin_dir) else {
                continue;
            };
            if admin_meta.file_type().is_symlink() || !admin_meta.is_dir() {
                continue;
            }
            let Ok(canon_admin) = fs::canonicalize(&admin_dir) else {
                continue;
            };
            if canon_admin == canon_wt_root || !canon_admin.starts_with(&canon_wt_root) {
                continue;
            }
            let Some(name) = admin_dir.file_name().and_then(|s| s.to_str()) else {
                continue;
            };

            // Read linked checkout path from `.git/worktrees/<name>/gitdir` (points to `<wt>/.git`).
            // Legacy v1 created checkouts at `<tmp>/wingwalk-wt-<hex>/worktree`, so git named the
            // admin entry `worktree`, `worktree1`, `worktree2`, etc. instead of `wingwalk-*`.
            let Some(linked_wt_dir) = read_metadata_file(&admin_dir.join("gitdir"), 16 * 1024)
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
                .filter(|p| p.file_name().is_some_and(|name| name == ".git"))
                .and_then(|p| p.parent().map(Path::to_path_buf))
            else {
                continue;
            };

            let is_wingwalk_admin = name.starts_with("wingwalk-");
            let has_legacy_wingwalk_wt_gitdir = is_legacy_worktree(&linked_wt_dir);
            if !is_wingwalk_admin && !has_legacy_wingwalk_wt_gitdir {
                continue;
            }

            if !fs::symlink_metadata(admin_dir.join("locked"))
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            {
                report.skipped_live_worktrees.push(name.to_owned());
                continue;
            }
            let checkout_exists = match fs::symlink_metadata(&linked_wt_dir) {
                Ok(_) => true,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                Err(_) => continue,
            };

            // Never trust markers in checkout contents. The registered admin
            // marker must belong to this project and point back to this admin.
            let marker_path = admin_dir.join(WORKTREE_OWNER_FILE);
            match fs::symlink_metadata(&marker_path) {
                Ok(_) => {
                    let Some(marker) = read_metadata_file(&marker_path, 16 * 1024)
                        .and_then(|s| serde_json::from_str::<WorktreeOwnerMarker>(&s).ok())
                        .filter(|m| {
                            m.pid > 0
                                && canon_ws.is_some()
                                && fs::canonicalize(&m.workspace_root).ok() == canon_ws
                        })
                    else {
                        report.skipped_live_worktrees.push(name.to_owned());
                        continue;
                    };
                    let owner_pid = marker.pid;
                    if liveness.is_pid_alive(owner_pid) {
                        report.skipped_live_worktrees.push(name.to_owned());
                        continue;
                    }

                    // Owner PID is confirmed dead via explicit owner marker.
                    // Fail closed: ONLY delete existing checkout dir if non-symlink & strictly inside
                    // canonical `std::env::temp_dir()`, distinct from workspace & never an ancestor!
                    if checkout_exists {
                        let wt_dir = &linked_wt_dir;
                        let Some((c_tmp, c_ws)) = canon_tmp.as_deref().zip(canon_ws.as_deref())
                        else {
                            report.skipped_live_worktrees.push(name.to_owned());
                            continue;
                        };
                        let Some(canon_wt) = is_safe_temp_worktree_dir(wt_dir, c_tmp, c_ws) else {
                            // Refuse to delete checkout outside canonical temp staging root or symlinked!
                            report.skipped_live_worktrees.push(name.to_owned());
                            continue;
                        };
                        if !linked_admin_matches(&canon_wt, &canon_admin)
                            || fs::remove_dir_all(&canon_wt).is_err()
                        {
                            report.skipped_live_worktrees.push(name.to_owned());
                            continue;
                        }
                        // Clean up now-empty enclosing `wingwalk-wt-*` parent directory inside temp_dir.
                        if let Some(parent) = canon_wt.parent()
                            && parent != c_tmp
                            && parent.starts_with(c_tmp)
                            && parent
                                .file_name()
                                .and_then(|s| s.to_str())
                                .is_some_and(|s| s.starts_with("wingwalk-wt-"))
                        {
                            let _ = fs::remove_dir(parent);
                        }
                    }
                    if canon_admin.starts_with(&canon_wt_root)
                        && fs::remove_dir_all(&canon_admin).is_ok()
                    {
                        report.pruned_worktrees.push(name.to_owned());
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    // No `.wingwalk-owner.json` marker: NEVER delete an existing checkout directory!
                    // Only prune the stale `.git/worktrees/<name>` admin entry if unlocked AND the
                    // target checkout is already missing (either legacy `wingwalk-wt-*` or dead-PID name).
                    let orphan = match parse_pid_from_wingwalk_name(name) {
                        Some(pid) => !liveness.is_pid_alive(pid),
                        None => name.starts_with("wingwalk-wt-") || has_legacy_wingwalk_wt_gitdir,
                    };
                    if orphan && !checkout_exists && fs::remove_dir_all(&canon_admin).is_ok() {
                        report.pruned_worktrees.push(name.to_owned());
                    } else {
                        report.skipped_live_worktrees.push(name.to_owned());
                    }
                }
                Err(_) => report.skipped_live_worktrees.push(name.to_owned()),
            }
        }
    }

    // 2. Prune only expired, recognized backups or abandoned empty directories.
    let backups_dir = journal_state_dir.join("backups");
    let now_ms = clock.now_ms();
    if fs::symlink_metadata(&backups_dir).is_ok_and(|meta| meta.is_dir())
        && let Ok(canon_backups) = fs::canonicalize(&backups_dir)
        && let Ok(entries) = fs::read_dir(&backups_dir)
    {
        for entry in entries.flatten() {
            let dir = entry.path();
            let Ok(dir_meta) = fs::symlink_metadata(&dir) else {
                continue;
            };
            if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
                continue;
            }
            let Ok(canon_dir) = fs::canonicalize(&dir) else {
                continue;
            };
            if canon_dir == canon_backups || !canon_dir.starts_with(&canon_backups) {
                continue;
            }
            let Some(name) = dir.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let manifest_path = dir.join("manifest.json");
            let parsed_manifest = read_metadata_file(&manifest_path, 16 * 1024 * 1024)
                .and_then(|raw| serde_json::from_str::<BackupManifest>(&raw).ok());
            match parsed_manifest {
                Some(manifest) => {
                    if !name.starts_with("bk-")
                        || !(2..=3).contains(&manifest.schema_version)
                        || manifest.owner_pid == 0
                        || manifest.created_at_ms > now_ms
                        || canon_ws.as_ref() != Some(&manifest.workspace_root)
                        || manifest.state.unfinished()
                        || manifest.backup_id != name
                    {
                        report.skipped_active_backups.push(name.to_owned());
                        continue;
                    }
                    let age_ms = now_ms.saturating_sub(manifest.created_at_ms);
                    if age_ms >= backup_ttl_ms
                        && !liveness.is_pid_alive(manifest.owner_pid)
                        && let Ok(_lease) = backup_lease(&canon_dir, true)
                        && recognized_backup(&canon_dir, &manifest).unwrap_or(false)
                    {
                        if canon_dir.starts_with(&canon_backups)
                            && fs::remove_dir_all(&canon_dir).is_ok()
                        {
                            report.pruned_backups.push(manifest.backup_id);
                        }
                    } else {
                        report.skipped_active_backups.push(manifest.backup_id);
                    }
                }
                None => {
                    // Never prune damaged manifests or unknown backups containing data.
                    if !name.starts_with("bk-")
                        || !fs::read_dir(&dir).is_ok_and(|mut entries| entries.next().is_none())
                    {
                        report.skipped_active_backups.push(name.to_owned());
                        continue;
                    }
                    // Empty abandoned backup directories are pruned only once
                    // directory mtime has aged past `backup_ttl_ms` (and strictly inside backups root).
                    let expired = dir_mtime_ms(&dir)
                        .is_some_and(|mtime| now_ms.saturating_sub(mtime) >= backup_ttl_ms);
                    if expired
                        && canon_dir.starts_with(&canon_backups)
                        && fs::remove_dir(&canon_dir).is_ok()
                    {
                        report.pruned_backups.push(name.to_owned());
                    } else {
                        report.skipped_active_backups.push(name.to_owned());
                    }
                }
            }
        }
    }

    report.pruned_worktrees.sort();
    report.skipped_live_worktrees.sort();
    report.pruned_backups.sort();
    report.skipped_active_backups.sort();
    Ok(report)
}

/// Never recursively delete unrelated or unrecognized items in a backup.
fn recognized_backup(dir: &Path, manifest: &BackupManifest) -> std::io::Result<bool> {
    let mut expected = std::collections::BTreeMap::new();
    for file in &manifest.files {
        if file.existed_before {
            let Some(digest) = file.before_sha256.as_deref() else {
                return Ok(false);
            };
            let name = format!("{digest}.blob");
            if digest.len() != 64
                || !digest.bytes().all(|b| b.is_ascii_hexdigit())
                || file.backup_blob.as_deref() != Some(format!("blobs/{name}").as_str())
            {
                return Ok(false);
            }
            expected.insert(name, file.before_size);
        }
    }
    for item in fs::read_dir(dir)? {
        let entry = item?;
        match entry.file_name().to_str() {
            Some("manifest.json") if entry.file_type()?.is_file() => {}
            Some("blobs") if entry.file_type()?.is_dir() => {
                for blob in fs::read_dir(entry.path())? {
                    let blob = blob?;
                    if !blob.file_type()?.is_file()
                        || expected.remove(blob.file_name().to_string_lossy().as_ref())
                            != Some(blob.metadata()?.len())
                    {
                        return Ok(false);
                    }
                }
            }
            _ => return Ok(false),
        }
    }
    Ok(expected.is_empty())
}

/// Delete only recognized legacy image or speech copies after explicit operator opt-in.
/// Older releases used a shared journal without recording a workspace or owner PID.
/// Give these files at least a day, even when backup cleanup requested a shorter TTL.
#[cfg(unix)]
pub fn purge_legacy_media(root: &Path, ttl_ms: u64, clock: &dyn Clock) -> Result<usize> {
    use rustix::fs::{AtFlags, Mode, OFlags, openat, statat, unlinkat};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let mut count = 0;
    if !root.try_exists()? {
        return Ok(0);
    }
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW;
    let journal = fs::OpenOptions::new()
        .read(true)
        .custom_flags(dir_flags.bits() as i32)
        .open(root)?;
    let uid = rustix::process::geteuid().as_raw();
    let private = |meta: &fs::Metadata| meta.uid() == uid && meta.mode() & 0o077 == 0;
    if !private(&journal.metadata()?) {
        return Err(RepairError::PolicyViolation(
            "legacy media cleanup requires a private journal".into(),
        ));
    }
    let _transaction = crate::journal::transaction_lock(root)?;
    for (dir, prefix) in [("explain-media", "media-"), ("stt-tmp", "stt-")] {
        let Ok(handle) = openat(&journal, dir, dir_flags, Mode::empty()) else {
            continue;
        };
        let handle = fs::File::from(handle);
        if !private(&handle.metadata()?) {
            continue;
        }
        for item in fs::read_dir(root.join(dir))? {
            let entry = item?;
            let name = entry.file_name();
            let Some((key, ext)) = name
                .to_str()
                .and_then(|n| n.strip_prefix(prefix))
                .and_then(|s| s.split_once('.'))
            else {
                continue;
            };
            if key.len() != 16
                || !key
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                || !entry.file_type()?.is_file()
            {
                continue;
            }
            let Ok(file) = openat(
                &handle,
                &name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
                Mode::empty(),
            ) else {
                continue;
            };
            let mut file = fs::File::from(file);
            let meta = file.metadata()?;
            if !meta.is_file() || !private(&meta) || meta.nlink() != 1 {
                continue;
            }
            let Some(age) = meta
                .modified()?
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .and_then(|d| u64::try_from(d.as_millis()).ok())
                .and_then(|ms| clock.now_ms().checked_sub(ms))
            else {
                continue;
            };
            if age < ttl_ms.max(24 * 60 * 60 * 1000) {
                continue;
            }
            let mut header = [0; 12];
            if file.read_exact(&mut header).is_err() {
                continue;
            }
            let magic = match (prefix, ext) {
                ("media-", "png") => header.starts_with(b"\x89PNG\r\n\x1a\n"),
                ("media-", "jpg") => header.starts_with(b"\xff\xd8\xff"),
                ("stt-", "wav") => header.starts_with(b"RIFF") && &header[8..] == b"WAVE",
                _ => false,
            };
            if magic
                && statat(&handle, &name, AtFlags::SYMLINK_NOFOLLOW)
                    .is_ok_and(|m| m.st_ino == meta.ino())
            {
                unlinkat(&handle, &name, AtFlags::empty()).map_err(std::io::Error::from)?;
                count += 1;
            }
        }
    }
    Ok(count)
}

#[cfg(not(unix))]
pub fn purge_legacy_media(_: &Path, _: u64, _: &dyn Clock) -> Result<usize> {
    Err(RepairError::PolicyViolation(
        "legacy media cleanup unavailable".into(),
    ))
}
