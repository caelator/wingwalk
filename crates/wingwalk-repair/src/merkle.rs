#![forbid(unsafe_code)]

//! SHA-256 Merkle tree workspace & git-control snapshotter.
//!
//! Replaces evadable `(mtime, len)` file fingerprints with streaming SHA-256 content digests,
//! and resolves both standard `.git` directories and linked-worktree `.git` regular pointer files
//! (`gitdir:` + `commondir`) so VCS control tampering (`config`, `HEAD`, `hooks/*`) is always caught.

use crate::error::{RepairError, Result};
use crate::policy::{
    canonical_path_within_root, normalize_rel_path, path_has_symlink_component, validate_rel_path,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use wingwalk_core::crypto::{sha256, to_hex};

const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Type of filesystem entry captured in a [`MerkleSnapshot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotEntryKind {
    File,
    Symlink,
}

/// Content-addressed digest entry for one workspace or git-control path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDigestEntry {
    pub kind: SnapshotEntryKind,
    pub len: u64,
    /// Deterministic 256-bit SHA-256 Merkle file digest (lowercase hex).
    pub sha256_hex: String,
}

/// Complete SHA-256 Merkle snapshot of workspace files and git control surfaces.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleSnapshot {
    /// Root Merkle hash committing to every entry in `entries`.
    pub root_hash: String,
    /// Root Merkle hash committing to every entry in `git_control`.
    pub git_control_hash: String,
    /// Workspace entries excluding Git control, dependency caches and private launcher data.
    pub entries: BTreeMap<PathBuf, FileDigestEntry>,
    /// Content-addressed git control entries (`.git` pointer, `config`, `HEAD`, `hooks/*`,
    /// plus resolved worktree `gitdir:` and `commondir` targets).
    pub git_control: BTreeMap<PathBuf, FileDigestEntry>,
}

impl MerkleSnapshot {
    /// Normalize approved writes out of the live post-apply snapshot.
    pub(crate) fn restore_inputs(&mut self, original: &Self, paths: &[String]) {
        for rel in paths {
            let path = Path::new(rel);
            if let Some(entry) = original.entries.get(path) {
                self.entries.insert(path.to_path_buf(), entry.clone());
            } else {
                self.entries.remove(path);
            }
        }
        self.root_hash = merkle_root_for_map(b"wingwalk-tree-v2", &self.entries);
    }
}

/// Exact structural delta between two [`MerkleSnapshot`]s.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SnapshotDiff {
    pub created: Vec<String>,
    pub modified: Vec<String>,
    pub deleted: Vec<String>,
    pub git_tampered: Vec<String>,
}

impl SnapshotDiff {
    /// Returns sorted deduplicated list of all created, modified, and deleted workspace paths.
    #[must_use]
    pub fn all_touched(&self) -> Vec<String> {
        let mut set = BTreeSet::new();
        for p in self
            .created
            .iter()
            .chain(self.modified.iter())
            .chain(self.deleted.iter())
        {
            set.insert(p.clone());
        }
        set.into_iter().collect()
    }
}

/// Computes a deterministic streaming 256-bit SHA-256 chunk-tree digest for a regular file
/// using a fixed 64 KiB buffer (constant memory regardless of file size).
pub fn hash_file_streaming(path: &Path) -> Result<(u64, String)> {
    hash_reader(File::open(path)?)
}

pub(crate) fn hash_reader(mut file: impl Read) -> Result<(u64, String)> {
    let mut buf = vec![0_u8; STREAM_CHUNK_BYTES];
    let mut chunk_hashes: Vec<[u8; 32]> = Vec::new();
    let mut total_len = 0_u64;

    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total_len = total_len.saturating_add(n as u64);
        chunk_hashes.push(sha256(&buf[..n]));
    }

    let mut commit = Vec::with_capacity(32 + chunk_hashes.len() * 32);
    commit.extend_from_slice(b"wingwalk-file-merkle-v2\0");
    commit.extend_from_slice(&total_len.to_be_bytes());
    for h in &chunk_hashes {
        commit.extend_from_slice(h);
    }
    Ok((total_len, to_hex(&sha256(&commit))))
}

fn hash_symlink_target(path: &Path) -> Result<(u64, String)> {
    let target = fs::read_link(path)?;
    let raw = target.to_string_lossy();
    let mut buf = Vec::with_capacity(24 + raw.len());
    buf.extend_from_slice(b"wingwalk-symlink-v2\0");
    buf.extend_from_slice(raw.as_bytes());
    Ok((raw.len() as u64, to_hex(&sha256(&buf))))
}

fn merkle_root_for_map(domain: &[u8], map: &BTreeMap<PathBuf, FileDigestEntry>) -> String {
    let mut buf = Vec::with_capacity(domain.len() + map.len() * 96);
    buf.extend_from_slice(domain);
    buf.push(0);
    for (rel, entry) in map {
        let rel_s = normalize_rel_path(rel);
        buf.extend_from_slice(&(rel_s.len() as u64).to_be_bytes());
        buf.extend_from_slice(rel_s.as_bytes());
        buf.push(match entry.kind {
            SnapshotEntryKind::File => b'F',
            SnapshotEntryKind::Symlink => b'L',
        });
        buf.extend_from_slice(&entry.len.to_be_bytes());
        buf.extend_from_slice(entry.sha256_hex.as_bytes());
    }
    to_hex(&sha256(&buf))
}

/// Project-private launcher data and dependency/build caches are never inputs
/// to the patch writer or the verifier. Regular files named target or
/// node_modules remain protected, including in nested source directories.
pub(crate) fn excluded_from_staging(name: &std::ffi::OsStr, is_dir: bool, at_root: bool) -> bool {
    name == ".git"
        || (is_dir
            && (name == "target" || name == "node_modules" || (at_root && name == ".wingwalk")))
}

fn collect_workspace_entries(
    root: &Path,
    dir: &Path,
    out: &mut BTreeMap<PathBuf, FileDigestEntry>,
) -> Result<()> {
    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        let path = entry.path();
        let name = entry.file_name();
        let ft = entry.file_type()?;
        if excluded_from_staging(&name, ft.is_dir(), dir == root) {
            continue;
        }
        if ft.is_symlink() {
            if let Ok(rel) = path.strip_prefix(root) {
                let (len, sha256_hex) = hash_symlink_target(&path)?;
                out.insert(
                    rel.to_path_buf(),
                    FileDigestEntry {
                        kind: SnapshotEntryKind::Symlink,
                        len,
                        sha256_hex,
                    },
                );
            }
            continue;
        }
        if ft.is_dir() {
            collect_workspace_entries(root, &path, out)?;
        } else if ft.is_file()
            && let Ok(rel) = path.strip_prefix(root)
        {
            // Fail closed on unreadable workspace files (e.g. `chmod 000`) instead of silently skipping.
            let (len, sha256_hex) = hash_file_streaming(&path)?;
            out.insert(
                rel.to_path_buf(),
                FileDigestEntry {
                    kind: SnapshotEntryKind::File,
                    len,
                    sha256_hex,
                },
            );
        }
    }
    Ok(())
}

fn record_git_control_file(label: &str, path: &Path, out: &mut BTreeMap<PathBuf, FileDigestEntry>) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        if let Ok((len, sha256_hex)) = hash_symlink_target(path) {
            out.insert(
                PathBuf::from(label),
                FileDigestEntry {
                    kind: SnapshotEntryKind::Symlink,
                    len,
                    sha256_hex,
                },
            );
        }
    } else if meta.is_file()
        && let Ok((len, sha256_hex)) = hash_file_streaming(path)
    {
        out.insert(
            PathBuf::from(label),
            FileDigestEntry {
                kind: SnapshotEntryKind::File,
                len,
                sha256_hex,
            },
        );
    }
}

fn record_git_dir_control(
    prefix: &str,
    git_dir: &Path,
    out: &mut BTreeMap<PathBuf, FileDigestEntry>,
) {
    for rel_file in [
        "config",
        "config.worktree",
        "HEAD",
        "commondir",
        "info/attributes",
    ] {
        record_git_control_file(
            &format!("{prefix}/{rel_file}"),
            &git_dir.join(rel_file),
            out,
        );
    }
    let hooks_dir = git_dir.join("hooks");
    if let Ok(entries) = fs::read_dir(&hooks_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                record_git_control_file(&format!("{prefix}/hooks/{name}"), &path, out);
            }
        }
    }
}

/// Snapshots `.git/config`, `.git/HEAD`, `.git/hooks/*`, and worktree `.git` pointer files
/// (resolving `gitdir:` and `commondir`) via SHA-256 content digests.
#[must_use]
pub fn snapshot_git_control(workspace_root: &Path) -> BTreeMap<PathBuf, FileDigestEntry> {
    let mut out = BTreeMap::new();
    let dot_git = workspace_root.join(".git");
    let Ok(meta) = fs::symlink_metadata(&dot_git) else {
        return out;
    };

    if meta.is_dir() {
        record_git_dir_control(".git", &dot_git, &mut out);
        return out;
    }

    if meta.file_type().is_symlink() {
        record_git_control_file(".git", &dot_git, &mut out);
        return out;
    }

    if meta.is_file() {
        record_git_control_file(".git", &dot_git, &mut out);
        if let Ok(raw) = fs::read_to_string(&dot_git)
            && let Some(rest) = raw
                .lines()
                .find_map(|l| l.trim().strip_prefix("gitdir:"))
                .map(str::trim)
            && !rest.is_empty()
        {
            let target = PathBuf::from(rest);
            let resolved_gitdir = if target.is_absolute() {
                target
            } else {
                workspace_root.join(target)
            };
            if resolved_gitdir.is_dir() {
                record_git_dir_control(".git-worktree", &resolved_gitdir, &mut out);
                let commondir_file = resolved_gitdir.join("commondir");
                if let Ok(common_raw) = fs::read_to_string(&commondir_file) {
                    let common_rel = common_raw.trim();
                    if !common_rel.is_empty() {
                        let common_p = PathBuf::from(common_rel);
                        let resolved_common = if common_p.is_absolute() {
                            common_p
                        } else {
                            resolved_gitdir.join(common_p)
                        };
                        if resolved_common.is_dir() {
                            record_git_dir_control(".git-common", &resolved_common, &mut out);
                        }
                    }
                }
            }
        }
    }

    out
}

/// Takes a full content-addressed SHA-256 [`MerkleSnapshot`] of `workspace_root` and its git control files.
pub fn snapshot_merkle_tree(workspace_root: &Path) -> Result<MerkleSnapshot> {
    if !workspace_root.is_dir() {
        return Err(RepairError::PolicyViolation(format!(
            "workspace root is not a directory: {}",
            workspace_root.display()
        )));
    }
    let mut entries = BTreeMap::new();
    collect_workspace_entries(workspace_root, workspace_root, &mut entries)?;
    let git_control = snapshot_git_control(workspace_root);
    let root_hash = merkle_root_for_map(b"wingwalk-tree-v2", &entries);
    let git_control_hash = merkle_root_for_map(b"wingwalk-git-v2", &git_control);

    Ok(MerkleSnapshot {
        root_hash,
        git_control_hash,
        entries,
        git_control,
    })
}

/// Computes the exact created, modified, deleted, and git-tampered deltas between two snapshots.
#[must_use]
pub fn diff_merkle_snapshots(before: &MerkleSnapshot, after: &MerkleSnapshot) -> SnapshotDiff {
    let mut diff = SnapshotDiff::default();

    for (rel, after_entry) in &after.entries {
        match before.entries.get(rel) {
            None => diff.created.push(normalize_rel_path(rel)),
            Some(prev_entry) if prev_entry != after_entry => {
                diff.modified.push(normalize_rel_path(rel));
            }
            Some(_) => {}
        }
    }
    for rel in before.entries.keys() {
        if !after.entries.contains_key(rel) {
            diff.deleted.push(normalize_rel_path(rel));
        }
    }

    if before.git_control_hash != after.git_control_hash {
        for (rel, after_entry) in &after.git_control {
            if before.git_control.get(rel) != Some(after_entry) {
                diff.git_tampered.push(normalize_rel_path(rel));
            }
        }
        for rel in before.git_control.keys() {
            if !after.git_control.contains_key(rel) {
                diff.git_tampered.push(normalize_rel_path(rel));
            }
        }
    }

    diff
}

/// Computes an untruncated SHA-256 digest committing to every staged file path and its exact
/// streaming file digest (or deletion marker) inside `root`, rejecting traversal and symlinks.
pub fn compute_staged_patch_digest(root: &Path, touched: &[String]) -> Result<String> {
    let canonical_root = fs::canonicalize(root)?;
    let unique: BTreeSet<&str> = touched
        .iter()
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .collect();

    let mut commit = Vec::with_capacity(64 + unique.len() * 96);
    commit.extend_from_slice(b"wingwalk-staged-v2\0");

    for rel_str in unique {
        let rel = Path::new(rel_str);
        validate_rel_path(rel)?;
        if path_has_symlink_component(root, rel) {
            return Err(RepairError::PolicyViolation(format!(
                "blocked symlink target `{rel_str}`"
            )));
        }
        let candidate = root.join(rel);
        if !canonical_path_within_root(&canonical_root, &candidate) {
            return Err(RepairError::PolicyViolation(format!(
                "blocked path outside canonical workspace `{rel_str}`"
            )));
        }

        let norm = normalize_rel_path(rel);
        commit.extend_from_slice(&(norm.len() as u64).to_be_bytes());
        commit.extend_from_slice(norm.as_bytes());
        commit.push(0);

        match fs::symlink_metadata(&candidate) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(RepairError::PolicyViolation(format!(
                    "blocked symlink target `{rel_str}`"
                )));
            }
            Ok(meta) if meta.is_file() => {
                let (len, digest_hex) = hash_file_streaming(&candidate)?;
                commit.push(b'F');
                commit.extend_from_slice(&len.to_be_bytes());
                commit.extend_from_slice(digest_hex.as_bytes());
            }
            Ok(_) => {
                return Err(RepairError::PolicyViolation(format!(
                    "unsupported non-regular staged target `{rel_str}`"
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                commit.push(b'D');
                commit.extend_from_slice(&0_u64.to_be_bytes());
            }
            Err(e) => return Err(RepairError::Io(e)),
        }
    }

    Ok(to_hex(&sha256(&commit)))
}
