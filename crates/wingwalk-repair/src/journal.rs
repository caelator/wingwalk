#![forbid(unsafe_code)]

//! Durable NDJSON Write-Ahead Log (WAL) + streaming disk backup journal (`backups/<id>/`)
//! with `0o600` permissions and 3-way edit conflict detection on undo.
//!
//! Survives process crashes and `auto_relaunch`, handles files of arbitrary size (`> 2 MiB`) via
//! streaming copy with zero unbounded RAM retention, and NEVER deletes pre-existing files on reject.

use crate::error::{RepairError, Result};
use crate::merkle::hash_file_streaming;
use crate::policy::{
    canonical_path_within_root, normalize_rel_path, path_has_symlink_component, validate_rel_path,
};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use wingwalk_core::Clock;
use wingwalk_core::crypto::{ct_eq, random_hex};
use wingwalk_sandbox::{ensure_private_dir, set_private_file_permissions, write_private_file};

/// Durable WAL event kind recorded in `wal.ndjson`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WalEventKind {
    Staged {
        patch_sha256: String,
        files_count: usize,
    },
    BackupCreated {
        backup_id: String,
        files_count: usize,
    },
    Promoted {
        backup_id: String,
        patch_sha256: String,
    },
    Rejected {
        reason: String,
    },
    Reverted {
        backup_id: String,
        forced: bool,
    },
    Failed {
        error: String,
    },
}

/// Single append-only line in `wal.ndjson`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalEntry {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub session_id: String,
    pub generation: u64,
    pub kind: WalEventKind,
}

/// Per-file durable backup metadata stored inside `backups/<id>/manifest.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupFileEntry {
    pub rel_path: String,
    /// True if the file existed in the live workspace before promotion/in-place mutation.
    pub existed_before: bool,
    /// Streaming SHA-256 digest of the original pre-patch file (if `existed_before`).
    pub before_sha256: Option<String>,
    pub before_size: u64,
    /// Relative path inside `backups/<id>/` to the content-addressed backup blob (if `existed_before`).
    pub backup_blob: Option<String>,
    /// Streaming SHA-256 digest recorded right after the patch was applied (for 3-way undo check).
    pub applied_sha256: Option<String>,
    /// True when applying the patch deleted the file.
    pub applied_deleted: bool,
}

/// Durable backup manifest stored atomically at `backups/<id>/manifest.json` (`0o600`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupManifest {
    pub schema_version: u32,
    pub backup_id: String,
    pub session_id: String,
    pub generation: u64,
    pub owner_pid: u32,
    pub created_at_ms: u64,
    pub workspace_root: PathBuf,
    pub patch_sha256: String,
    pub files: Vec<BackupFileEntry>,
}

/// Outcome of a 3-way checked undo operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UndoOutcome {
    /// Cleanly restored all pre-existing files and removed newly created files.
    Restored {
        restored_files: Vec<String>,
        removed_created_files: Vec<String>,
    },
    /// Live workspace was edited by the user after the patch was applied; undo aborted safely.
    Conflict { conflicting_paths: Vec<String> },
}

/// Persistent WAL & streaming disk backup store rooted at a private `0o700` state directory.
#[derive(Clone)]
pub struct JournalStore {
    root_dir: PathBuf,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for JournalStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JournalStore")
            .field("root_dir", &self.root_dir)
            .finish()
    }
}

impl JournalStore {
    /// Opens or initializes a `JournalStore` at `root_dir` (`0o700` dir + `backups/`).
    pub fn open(root_dir: impl Into<PathBuf>, clock: Arc<dyn Clock>) -> Result<Self> {
        let root = root_dir.into();
        ensure_private_dir(&root)?;
        ensure_private_dir(&root.join("backups"))?;
        Ok(Self {
            root_dir: root,
            clock,
        })
    }

    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    #[must_use]
    pub fn wal_path(&self) -> PathBuf {
        self.root_dir.join("wal.ndjson")
    }

    #[must_use]
    pub fn backups_dir(&self) -> PathBuf {
        self.root_dir.join("backups")
    }

    /// Appends a single durable NDJSON WAL entry with `0o600` permissions and `sync_all`.
    pub fn append_wal(
        &self,
        session_id: &str,
        generation: u64,
        kind: WalEventKind,
    ) -> Result<WalEntry> {
        let existing = self.read_wal()?;
        let next_seq = existing.last().map_or(1, |e| e.seq.saturating_add(1));
        let entry = WalEntry {
            seq: next_seq,
            timestamp_ms: self.clock.now_ms(),
            session_id: session_id.to_owned(),
            generation,
            kind,
        };
        let line = serde_json::to_string(&entry)?;
        let wal_path = self.wal_path();
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&wal_path)?;
        file.write_all(line.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        set_private_file_permissions(&wal_path)?;
        Ok(entry)
    }

    /// Reads all durable WAL entries in chronological sequence order.
    pub fn read_wal(&self) -> Result<Vec<WalEntry>> {
        let wal_path = self.wal_path();
        if !wal_path.exists() {
            return Ok(Vec::new());
        }
        let file = File::open(&wal_path)?;
        let reader = BufReader::new(file);
        let mut entries = Vec::new();
        for line in reader.lines() {
            let line = line?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(entry) = serde_json::from_str::<WalEntry>(trimmed) {
                entries.push(entry);
            }
        }
        Ok(entries)
    }

    /// Streams every pre-existing live target file (regardless of file size, including `> 2 MiB`)
    /// into `<root_dir>/backups/<backup_id>/blobs/` with `0o600` permissions and writes an atomic
    /// `manifest.json`.
    pub fn create_streaming_backup(
        &self,
        session_id: &str,
        generation: u64,
        workspace_root: &Path,
        touched: &[String],
        patch_sha256: &str,
    ) -> Result<BackupManifest> {
        let canon_ws = fs::canonicalize(workspace_root)?;
        let backup_id = format!("bk-{}-{}", self.clock.now_ms(), random_hex(6));
        let backup_dir = self.backups_dir().join(&backup_id);
        let blobs_dir = backup_dir.join("blobs");
        ensure_private_dir(&backup_dir)?;
        ensure_private_dir(&blobs_dir)?;

        let mut files = Vec::with_capacity(touched.len());
        for rel_str in touched {
            let rel = Path::new(rel_str);
            validate_rel_path(rel)?;
            if path_has_symlink_component(workspace_root, rel) {
                return Err(RepairError::PolicyViolation(format!(
                    "blocked symlink during backup: `{rel_str}`"
                )));
            }
            let live_path = workspace_root.join(rel);
            if !canonical_path_within_root(&canon_ws, &live_path) {
                return Err(RepairError::PolicyViolation(format!(
                    "blocked path escape during backup: `{rel_str}`"
                )));
            }

            let norm = normalize_rel_path(rel);
            match fs::symlink_metadata(&live_path) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(RepairError::PolicyViolation(format!(
                        "blocked symlink during backup: `{rel_str}`"
                    )));
                }
                Ok(meta) if meta.is_file() => {
                    let (len, digest) = hash_file_streaming(&live_path)?;
                    let blob_rel = format!("blobs/{digest}.blob");
                    let blob_path = backup_dir.join(&blob_rel);
                    if !blob_path.exists() {
                        stream_copy_private_atomic(&live_path, &blob_path)?;
                    }
                    files.push(BackupFileEntry {
                        rel_path: norm,
                        existed_before: true,
                        before_sha256: Some(digest),
                        before_size: len,
                        backup_blob: Some(blob_rel),
                        applied_sha256: None,
                        applied_deleted: false,
                    });
                }
                Ok(_) => {
                    return Err(RepairError::PolicyViolation(format!(
                        "unsupported non-regular file during backup: `{rel_str}`"
                    )));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    files.push(BackupFileEntry {
                        rel_path: norm,
                        existed_before: false,
                        before_sha256: None,
                        before_size: 0,
                        backup_blob: None,
                        applied_sha256: None,
                        applied_deleted: false,
                    });
                }
                Err(e) => return Err(RepairError::Io(e)),
            }
        }

        let manifest = BackupManifest {
            schema_version: 2,
            backup_id: backup_id.clone(),
            session_id: session_id.to_owned(),
            generation,
            owner_pid: std::process::id(),
            created_at_ms: self.clock.now_ms(),
            workspace_root: canon_ws,
            patch_sha256: patch_sha256.to_owned(),
            files,
        };
        self.write_manifest_atomic(&backup_dir, &manifest)?;
        let _ = self.append_wal(
            session_id,
            generation,
            WalEventKind::BackupCreated {
                backup_id,
                files_count: manifest.files.len(),
            },
        )?;
        Ok(manifest)
    }

    /// Records the post-promotion live file digests into `manifest.json` so subsequent 3-way
    /// undo checks detect any user edits made after patch promotion.
    pub fn record_applied_state(&self, backup_id: &str) -> Result<BackupManifest> {
        let mut manifest = self.load_backup(backup_id)?;
        for entry in &mut manifest.files {
            let live_path = manifest.workspace_root.join(&entry.rel_path);
            match fs::symlink_metadata(&live_path) {
                Ok(meta) if meta.is_file() => {
                    let (_, digest) = hash_file_streaming(&live_path)?;
                    entry.applied_sha256 = Some(digest);
                    entry.applied_deleted = false;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    entry.applied_sha256 = None;
                    entry.applied_deleted = true;
                }
                Ok(_) => {
                    return Err(RepairError::PolicyViolation(format!(
                        "unexpected non-regular file after apply: `{}`",
                        entry.rel_path
                    )));
                }
                Err(e) => return Err(RepairError::Io(e)),
            }
        }
        let backup_dir = self.backups_dir().join(&manifest.backup_id);
        self.write_manifest_atomic(&backup_dir, &manifest)?;
        Ok(manifest)
    }

    /// Loads a persisted [`BackupManifest`] by `backup_id` (survives process restart / relaunch).
    pub fn load_backup(&self, backup_id: &str) -> Result<BackupManifest> {
        validate_backup_id(backup_id)?;
        let manifest_path = self.backups_dir().join(backup_id).join("manifest.json");
        if !manifest_path.is_file() {
            return Err(RepairError::BackupNotFound(backup_id.to_owned()));
        }
        let raw = fs::read_to_string(&manifest_path)?;
        Ok(serde_json::from_str(&raw)?)
    }

    /// Lists all persisted backup manifests sorted newest-first by `created_at_ms`.
    pub fn list_backups(&self) -> Result<Vec<BackupManifest>> {
        let mut out = Vec::new();
        let dir = self.backups_dir();
        if !dir.is_dir() {
            return Ok(out);
        }
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path().join("manifest.json");
            if path.is_file()
                && let Ok(raw) = fs::read_to_string(&path)
                && let Ok(manifest) = serde_json::from_str::<BackupManifest>(&raw)
            {
                out.push(manifest);
            }
        }
        out.sort_by(|a, b| b.created_at_ms.cmp(&a.created_at_ms));
        Ok(out)
    }

    /// Safely reverts a rejected in-place patch using `backup_id`.
    ///
    /// Restores EVERY pre-existing file (including `> 2 MiB` files!) from its streaming disk blob,
    /// and ONLY deletes files where `existed_before == false`.
    pub fn revert_rejected_in_place(&self, backup_id: &str) -> Result<UndoOutcome> {
        self.restore_backup_internal(backup_id, true, false)
    }

    /// Performs a **3-way edit check** undo against `backup_id`:
    ///
    /// - If `!force`, checks every file's current live SHA-256 against `applied_sha256` (or
    ///   `applied_deleted`). Any divergence returns [`UndoOutcome::Conflict`] without clobbering
    ///   user edits made after promotion!
    /// - When clean (or `force == true`), atomically restores every pre-existing file from its
    ///   disk blob and deletes ONLY files created by the patch (`!existed_before`).
    pub fn undo_backup(&self, backup_id: &str, force: bool) -> Result<UndoOutcome> {
        let outcome = self.restore_backup_internal(backup_id, force, true)?;
        if matches!(outcome, UndoOutcome::Restored { .. }) {
            let manifest = self.load_backup(backup_id)?;
            let _ = self.append_wal(
                &manifest.session_id,
                manifest.generation,
                WalEventKind::Reverted {
                    backup_id: backup_id.to_owned(),
                    forced: force,
                },
            )?;
        }
        Ok(outcome)
    }

    fn restore_backup_internal(
        &self,
        backup_id: &str,
        force: bool,
        check_three_way: bool,
    ) -> Result<UndoOutcome> {
        let manifest = self.load_backup(backup_id)?;
        let backup_dir = self.backups_dir().join(&manifest.backup_id);
        let canon_ws = fs::canonicalize(&manifest.workspace_root)?;

        if check_three_way && !force {
            let mut conflicts = Vec::new();
            for entry in &manifest.files {
                let rel = Path::new(&entry.rel_path);
                validate_rel_path(rel)?;
                let live_path = manifest.workspace_root.join(rel);
                if entry.applied_deleted {
                    if live_path.exists() {
                        conflicts.push(entry.rel_path.clone());
                    }
                } else if let Some(ref expected_applied) = entry.applied_sha256 {
                    match fs::symlink_metadata(&live_path) {
                        Ok(meta) if meta.is_file() => {
                            let (_, live_digest) = hash_file_streaming(&live_path)?;
                            if !ct_eq(live_digest.as_bytes(), expected_applied.as_bytes()) {
                                conflicts.push(entry.rel_path.clone());
                            }
                        }
                        _ => conflicts.push(entry.rel_path.clone()),
                    }
                }
            }
            if !conflicts.is_empty() {
                return Ok(UndoOutcome::Conflict {
                    conflicting_paths: conflicts,
                });
            }
        }

        let mut restored_files = Vec::new();
        let mut removed_created_files = Vec::new();

        for entry in &manifest.files {
            let rel = Path::new(&entry.rel_path);
            validate_rel_path(rel)?;
            if path_has_symlink_component(&manifest.workspace_root, rel) {
                return Err(RepairError::PolicyViolation(format!(
                    "blocked symlink during restore: `{}`",
                    entry.rel_path
                )));
            }
            let live_path = manifest.workspace_root.join(rel);
            if !canonical_path_within_root(&canon_ws, &live_path) {
                return Err(RepairError::PolicyViolation(format!(
                    "blocked path escape during restore: `{}`",
                    entry.rel_path
                )));
            }

            if entry.existed_before {
                let Some(ref blob_rel) = entry.backup_blob else {
                    return Err(RepairError::ToctouViolation(format!(
                        "missing backup blob for pre-existing file `{}`",
                        entry.rel_path
                    )));
                };
                let blob_path = backup_dir.join(blob_rel);
                if !blob_path.is_file() {
                    return Err(RepairError::ToctouViolation(format!(
                        "backup blob missing on disk for `{}`",
                        entry.rel_path
                    )));
                }
                if let Some(ref expected_before) = entry.before_sha256 {
                    let (_, actual_blob_digest) = hash_file_streaming(&blob_path)?;
                    if !ct_eq(actual_blob_digest.as_bytes(), expected_before.as_bytes()) {
                        return Err(RepairError::ToctouViolation(format!(
                            "backup blob digest corrupted for `{}`",
                            entry.rel_path
                        )));
                    }
                }
                stream_copy_atomic_workspace(&blob_path, &live_path)?;
                restored_files.push(entry.rel_path.clone());
            } else if live_path.is_file() {
                fs::remove_file(&live_path)?;
                removed_created_files.push(entry.rel_path.clone());
            }
        }

        Ok(UndoOutcome::Restored {
            restored_files,
            removed_created_files,
        })
    }

    fn write_manifest_atomic(&self, backup_dir: &Path, manifest: &BackupManifest) -> Result<()> {
        let body = serde_json::to_vec_pretty(manifest)?;
        let tmp = backup_dir.join(format!(".manifest-tmp-{}.json", random_hex(6)));
        write_private_file(&tmp, &body)?;
        let dest = backup_dir.join("manifest.json");
        fs::rename(&tmp, &dest)?;
        set_private_file_permissions(&dest)?;
        Ok(())
    }
}

fn validate_backup_id(backup_id: &str) -> Result<()> {
    if backup_id.is_empty()
        || backup_id.contains('/')
        || backup_id.contains('\\')
        || backup_id.contains("..")
        || backup_id.contains('\0')
    {
        return Err(RepairError::PolicyViolation(format!(
            "invalid backup id `{backup_id}`"
        )));
    }
    Ok(())
}

/// Streaming copy from `src` to `dst` via a sibling `0o600` temp file + `sync_all` + atomic `rename`.
pub fn stream_copy_private_atomic(src: &Path, dst: &Path) -> Result<()> {
    if let Some(parent) = dst.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_private_dir(parent)?;
    }
    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp = parent.join(format!(".blob-tmp-{}", random_hex(8)));

    let mut reader = File::open(src)?;
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut writer = opts.open(&tmp)?;
    std::io::copy(&mut reader, &mut writer)?;
    writer.sync_all()?;
    drop(writer);
    fs::rename(&tmp, dst)?;
    set_private_file_permissions(dst)?;
    Ok(())
}

/// Streaming atomic replacement of a workspace file via sibling temp file + `sync_all` + `rename`.
pub fn stream_copy_atomic_workspace(src: &Path, dst: &Path) -> Result<()> {
    if let Some(parent) = dst.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp = parent.join(format!(".wingwalk-promote-{}", random_hex(8)));

    let mut reader = File::open(src)?;
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    let mut writer = opts.open(&tmp)?;
    std::io::copy(&mut reader, &mut writer)?;
    writer.sync_all()?;
    drop(writer);

    // Preserve executable/mode bits of existing destination file when present on Unix.
    #[cfg(unix)]
    if let Ok(meta) = fs::symlink_metadata(dst)
        && meta.is_file()
    {
        let _ = fs::set_permissions(&tmp, meta.permissions());
    }

    fs::rename(&tmp, dst)?;
    Ok(())
}
