#![forbid(unsafe_code)]

//! Durable NDJSON Write-Ahead Log (WAL) + streaming disk backup journal (`backups/<id>/`)
//! with `0o600` permissions and 3-way edit conflict detection on undo.
//!
//! Survives process crashes and `auto_relaunch`, streams large files within a private storage budget,
//! and never deletes pre-existing files on reject.

use crate::error::{RepairError, Result};
use crate::merkle::{compute_staged_patch_digest, hash_file_streaming, hash_reader};
use crate::policy::{
    canonical_path_within_root, normalize_rel_path, path_has_symlink_component, validate_rel_path,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use wingwalk_core::Clock;
use wingwalk_core::crypto::{ct_eq, random_hex};
use wingwalk_sandbox::{ensure_private_dir, set_private_file_permissions, write_private_file};

/// Reserve recovery evidence first, then keep up to 8 MiB of recent history.
const WAL_MAX_BYTES: u64 = 16 * 1024 * 1024;
const WAL_RECENT_BYTES: u64 = WAL_MAX_BYTES / 2;
const WAL_RECORD_BYTES: u64 = 4 * 1024 * 1024;
const WAL_TEMP: &str = ".wal.compacting";
const WAL_PENDING: &str = ".wal.pending";
const WAL_EVIDENCE: &str = "wal.torn.ndjson";

const MAX_BACKUPS: usize = 4096;
const MAX_BACKUP_FILES: usize = 65_536;
const MAX_BLOB_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_METADATA_BYTES: u64 = 64 * 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;

fn backup_full(resource: &str) -> RepairError {
    RepairError::PolicyViolation(format!(
        "backup {resource} limit reached, preserve recovery data and review expired backups"
    ))
}

/// Inventory the fixed-depth store under the admission lock. Count actual
/// files, including abandoned partial writes. Never trust a manifest's
/// claimed sizes or traverse a link. The quotas bound the scan itself.
struct BackupBudget {
    files: usize,
    blobs: u64,
    metadata: u64,
}

impl BackupBudget {
    fn available(root: &Path) -> Result<Self> {
        let mut budget = Self {
            files: MAX_BACKUP_FILES,
            blobs: MAX_BLOB_BYTES,
            metadata: MAX_METADATA_BYTES,
        };
        if !fs::symlink_metadata(root)?.is_dir() {
            return Err(RepairError::PolicyViolation(
                "invalid backups directory".into(),
            ));
        }
        for (index, backup) in fs::read_dir(root)?.enumerate() {
            let backup = backup?;
            if index + 1 >= MAX_BACKUPS {
                return Err(backup_full("count"));
            }
            if !backup.file_type()?.is_dir() {
                budget.reserve_file(backup, false)?;
                continue;
            }
            for entry in fs::read_dir(backup.path())? {
                let entry = entry?;
                if entry.file_name() == "blobs" && entry.file_type()?.is_dir() {
                    for blob in fs::read_dir(entry.path())? {
                        budget.reserve_file(blob?, true)?;
                    }
                } else {
                    budget.reserve_file(entry, false)?;
                }
            }
        }
        Ok(budget)
    }

    fn reserve_file(&mut self, file: fs::DirEntry, blob: bool) -> Result<()> {
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(RepairError::PolicyViolation(
                "unexpected backup entry".into(),
            ));
        }
        self.charge(meta.len(), blob)
    }

    fn charge(&mut self, bytes: u64, blob: bool) -> Result<()> {
        self.files = self
            .files
            .checked_sub(1)
            .ok_or_else(|| backup_full("file count"))?;
        if blob {
            self.blobs = self
                .blobs
                .checked_sub(bytes)
                .ok_or_else(|| backup_full("blob storage"))?;
        } else {
            // Allow manifests to acquire a 64-character applied digest per
            // file and change state without running quota checks on recovery.
            let reserved = bytes.saturating_add(bytes.div_ceil(2));
            self.metadata = self
                .metadata
                .checked_sub(reserved)
                .ok_or_else(|| backup_full("metadata"))?;
        }
        Ok(())
    }
}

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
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
    /// Unix rwx bits are per path, even when two files share a backup blob.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_mode: Option<u32>,
    pub before_size: u64,
    /// Relative path inside `backups/<id>/` to the content-addressed backup blob (if `existed_before`).
    pub backup_blob: Option<String>,
    /// Streaming SHA-256 digest recorded right after the patch was applied (for 3-way undo check).
    pub applied_sha256: Option<String>,
    /// Protect post-promotion permission changes in the three-way undo check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_mode: Option<u32>,
    /// True when applying the patch deleted the file.
    pub applied_deleted: bool,
}

/// A manifest records the expected before/after digests before any path changes.
/// Every incomplete transaction converges to the original bytes on recovery.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupState {
    #[default]
    Legacy,
    Prepared,
    Applying,
    Applied,
    Reverting,
    Reverted,
}

impl BackupState {
    pub(crate) fn unfinished(self) -> bool {
        matches!(self, Self::Applying | Self::Reverting)
    }
}

/// Durable backup manifest stored atomically at `backups/<id>/manifest.json` (`0o600`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupManifest {
    pub schema_version: u32,
    #[serde(default)]
    pub state: BackupState,
    #[serde(default)]
    pub verified: bool,
    pub backup_id: String,
    pub session_id: String,
    pub generation: u64,
    pub owner_pid: u32,
    pub created_at_ms: u64,
    pub workspace_root: PathBuf,
    pub patch_sha256: String,
    pub files: Vec<BackupFileEntry>,
}

impl BackupManifest {
    pub(crate) fn has_valid_modes(&self) -> bool {
        (2..=4).contains(&self.schema_version)
            && self.files.iter().all(|entry| {
                entry.before_mode.is_none_or(|m| m <= 0o777)
                    && entry.applied_mode.is_none_or(|m| m <= 0o777)
                    && (self.schema_version < 4
                        || (entry.before_mode.is_some() == entry.existed_before
                            && entry.applied_mode.is_some() == entry.applied_sha256.is_some()))
            })
    }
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
    workspace_id: Option<String>,
    cursor: Arc<Mutex<WalCursor>>,
}

impl std::fmt::Debug for JournalStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JournalStore")
            .field("root_dir", &self.root_dir)
            .finish()
    }
}

/// RAII cleanup guard unlinking a temp file if an operation fails before atomic rename.
struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// RAII cleanup guard removing a partial backup directory if backup creation fails before
/// `manifest.json` is atomically committed (preventing leaked manifest-less dirs).
struct TempDirGuard {
    path: PathBuf,
    armed: bool,
}

impl TempDirGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

/// Each opener has a separate file description. The kernel releases its
/// advisory lock on normal drop and on abrupt process termination.
fn locked_file(path: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).read(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
    }
    let file = opts.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(RepairError::PolicyViolation(format!(
            "invalid journal file {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // The transaction, WAL guard, and WAL must never alias each other.
        // Locking two descriptors for the same inode would deadlock the caller.
        if metadata.nlink() != 1 {
            return Err(RepairError::PolicyViolation(
                "refusing hard-linked journal or lock".into(),
            ));
        }
        rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive)
            .map_err(std::io::Error::from)?;
    }
    #[cfg(not(unix))]
    return Err(RepairError::PolicyViolation(
        "journal locking unavailable on this platform".into(),
    ));
    #[cfg(unix)]
    Ok(file)
}

pub(crate) fn transaction_lock(root: &Path) -> Result<File> {
    locked_file(&root.join(".transaction.lock"))
}

/// A replacement WAL has a new inode and offsets, so openers must lock
/// a stable sibling *before* opening the data file.
fn locked_wal(root: &Path) -> Result<(File, File)> {
    let guard = locked_file(&root.join(".wal.lock"))?;
    let path = root.join("wal.ndjson");
    let creating = !path.try_exists()?;
    if creating && (root.join(WAL_TEMP).try_exists()? || root.join(WAL_PENDING).try_exists()?) {
        return Err(RepairError::PolicyViolation(
            "missing journal during compaction, preserving temporary file".into(),
        ));
    }
    let file = locked_file(&path)?;
    if creating {
        sync_parent_dir(root)?;
    }
    if let Some(line) = read_wal_aux(&root.join(WAL_PENDING), WAL_RECORD_BYTES)? {
        complete_pending(root, &file, &line)?;
    }
    Ok((guard, file))
}

/// The hot path is a series of appends by a single opener. If another
/// writer touched or compacted the file, validate the new history first.
struct WalCursor {
    metadata: fs::Metadata,
    seq: u64,
}

impl WalCursor {
    fn matches(&self, current: &fs::Metadata) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let old = &self.metadata;
            current.dev() == old.dev()
                && current.ino() == old.ino()
                && current.len() == old.len()
                && current.ctime() == old.ctime()
                && current.ctime_nsec() == old.ctime_nsec()
        }
        #[cfg(not(unix))]
        false
    }
}

fn scan_wal(
    file: &mut (impl Read + Seek),
    mut visit: impl FnMut(WalEntry, u64, &[u8]) -> Result<()>,
) -> Result<u64> {
    file.rewind()?;
    let mut offset = 0;
    let mut seq = 0;
    let mut reader = BufReader::new(file);
    let mut line = String::new();
    loop {
        line.clear();
        let len = reader
            .by_ref()
            .take(WAL_RECORD_BYTES + 1)
            .read_line(&mut line)? as u64;
        if len == 0 {
            return Ok(seq);
        }
        if len > WAL_RECORD_BYTES {
            return Err(RepairError::PolicyViolation(format!(
                "oversized journal record at offset {offset}"
            )));
        }
        let entry: WalEntry = serde_json::from_str(&line).map_err(|err| {
            RepairError::PolicyViolation(format!(
                "damaged journal record at offset {offset}: {err}"
            ))
        })?;
        if !line.ends_with('\n') || entry.seq <= seq {
            return Err(RepairError::PolicyViolation(format!(
                "incomplete or unordered journal record at offset {offset}"
            )));
        }
        seq = entry.seq;
        visit(entry, offset, line.as_bytes())?;
        offset += len;
    }
}

// Only the holder of .wal.lock can create this reserved scratch file. A
// crash before rename always leaves the validated original authoritative.
fn discard_compaction_temp(root: &Path) -> Result<()> {
    let path = root.join(WAL_TEMP);
    match fs::symlink_metadata(&path) {
        Ok(m) if m.is_file() && m.len() <= WAL_MAX_BYTES => fs::remove_file(path)?,
        Ok(_) => {
            return Err(RepairError::PolicyViolation(
                "invalid WAL scratch file".into(),
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

/// Replacement, append intent and legacy evidence share a private scratch
/// path. The stable sibling lock serializes publishers across processes.
fn publish_wal_file(root: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    discard_compaction_temp(root)?;
    let tmp = root.join(WAL_TEMP);
    write_private_file(&tmp, bytes)?;
    let mut cleanup = TempFileGuard::new(tmp.clone());
    fs::rename(tmp, root.join(name))?;
    cleanup.disarm();
    sync_parent_dir(root)
}

fn read_wal_aux(path: &Path, max: u64) -> Result<Option<Vec<u8>>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) if m.is_file() && m.len() <= max => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        _ => {
            return Err(RepairError::PolicyViolation(
                "invalid WAL recovery file".into(),
            ));
        }
    };
    let mut buf = Vec::new();
    backup_source(path, meta.len())?
        .take(max + 1)
        .read_to_end(&mut buf)?;
    if buf.len() as u64 != meta.len() {
        return Err(RepairError::ToctouViolation(
            "WAL recovery file changed".into(),
        ));
    }
    Ok(Some(buf))
}

fn wal_bytes(mut file: &File) -> Result<Vec<u8>> {
    file.rewind()?;
    let mut bytes = Vec::new();
    file.take(WAL_MAX_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > WAL_MAX_BYTES {
        return Err(wal_full());
    }
    Ok(bytes)
}

fn commit_pending(root: &Path, mut file: &File, suffix: &[u8]) -> Result<()> {
    file.write_all(suffix)?;
    file.sync_all()?;
    fs::remove_file(root.join(WAL_PENDING))?;
    sync_parent_dir(root)
}

/// A durable intent describes exactly one next line. Finish only a matching
/// prefix, or acknowledge an already-synced record without duplicating it.
fn complete_pending(root: &Path, file: &File, line: &[u8]) -> Result<()> {
    let invalid =
        || RepairError::PolicyViolation("WAL append intent does not match journal".into());
    let record: WalEntry = serde_json::from_slice(line).map_err(|_| invalid())?;
    if line.strip_suffix(b"\n") != Some(serde_json::to_vec(&record)?.as_slice()) {
        return Err(invalid());
    }
    let bytes = wal_bytes(file)?;
    let start = if bytes.ends_with(line) {
        bytes.len() - line.len()
    } else {
        bytes.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1)
    };
    let seq = scan_wal(&mut std::io::Cursor::new(&bytes[..start]), |_, _, _| Ok(()))?;
    if start + line.len() > WAL_MAX_BYTES as usize || seq.checked_add(1) != Some(record.seq) {
        return Err(invalid());
    }
    let suffix = line.strip_prefix(&bytes[start..]).ok_or_else(invalid)?;
    commit_pending(root, file, suffix)
}

/// Older releases appended without an intent. Accept only an incomplete
/// serialized next record following a fully validated prefix. Preserve the
/// exact old file before publishing a replacement, never trusting scratch
/// data to supply the missing bytes. Manifest recovery handles unfinished
/// transactions under the workspace lock.
fn recover_legacy_tail(root: &Path, file: &mut File) -> Result<()> {
    if file.metadata()?.len() == 0 {
        return Ok(());
    }
    file.seek(std::io::SeekFrom::End(-1))?;
    let mut last = [0];
    file.read_exact(&mut last)?;
    if last[0] == b'\n' {
        return Ok(());
    }
    let mut bytes = wal_bytes(file)?;
    let start = bytes.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
    let (prefix, tail) = bytes.split_at(start);
    let seq = scan_wal(&mut std::io::Cursor::new(prefix), |_, _, _| Ok(()))?;
    let invalid =
        || RepairError::PolicyViolation(format!("damaged journal record at offset {start}"));
    let next = seq.checked_add(1).ok_or_else(invalid)?;
    let expected = format!("{{\"seq\":{next},");
    if tail.len() as u64 >= WAL_RECORD_BYTES
        || !(tail.starts_with(expected.as_bytes()) || expected.as_bytes().starts_with(tail))
    {
        return Err(invalid());
    }
    let complete = match serde_json::from_slice::<WalEntry>(tail) {
        Ok(entry) if entry.seq == next => true,
        Err(err) if err.is_eof() => false,
        _ => return Err(invalid()),
    };
    match read_wal_aux(&root.join(WAL_EVIDENCE), WAL_MAX_BYTES)? {
        Some(old) if old != bytes => {
            return Err(RepairError::PolicyViolation(
                "another torn journal exists, archive wal.torn.ndjson before recovery".into(),
            ));
        }
        Some(_) => {}
        None => publish_wal_file(root, WAL_EVIDENCE, &bytes)?,
    }
    if complete {
        bytes.push(b'\n');
    } else {
        bytes.truncate(start);
    }
    publish_wal_file(root, "wal.ndjson", &bytes)?;
    *file = locked_file(&root.join("wal.ndjson"))?;
    Ok(())
}

fn wal_full() -> RepairError {
    RepairError::PolicyViolation(
        "journal full of recovery records, preserve the journal and review expired backups".into(),
    )
}

/// Two streaming passes under the WAL lock. Keep the original bytes of
/// selected records, so fields from other versions survive rotation.
/// No backup or manifest is edited here. If the protected set cannot fit,
/// leave the entire input in place rather than dropping recovery evidence.
fn compact_wal(root: &Path, file: &mut File, append: &[u8]) -> Result<fs::Metadata> {
    let mut protected = BTreeMap::new();
    let mut generations = BTreeMap::new();
    let mut protected_bytes = append.len() as u64;
    let mut fence_bytes = 0;
    let size = file.metadata()?.len();
    let backups = root.join("backups");
    if !fs::symlink_metadata(&backups)?.is_dir() {
        return Err(RepairError::PolicyViolation(
            "invalid backups directory".into(),
        ));
    }
    scan_wal(file, |entry, offset, line| {
        let len = line.len() as u64;
        // A legacy unscoped record is visible to every workspace.
        let fence = generations.entry(entry.workspace_id).or_insert((0, 0, 0));
        if entry.generation >= fence.0 {
            fence_bytes = fence_bytes - fence.2 + len;
            *fence = (entry.generation, entry.seq, len);
        }
        let backed = match entry.kind {
            WalEventKind::BackupCreated { backup_id, .. }
            | WalEventKind::Promoted { backup_id, .. }
            | WalEventKind::Reverted { backup_id, .. } => {
                validate_backup_id(&backup_id)?;
                match fs::symlink_metadata(backups.join(backup_id)) {
                    Ok(_) => true,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                    Err(e) => return Err(e.into()),
                }
            }
            _ => false,
        };
        if backed || offset + len == size {
            protected.insert(entry.seq, len);
            protected_bytes += len;
        }
        if protected_bytes > WAL_MAX_BYTES || fence_bytes > WAL_MAX_BYTES {
            return Err(wal_full());
        }
        Ok(())
    })?;
    for (_, seq, len) in generations.into_values() {
        if protected.insert(seq, len).is_none() {
            protected_bytes += len;
        }
    }
    let budget = WAL_MAX_BYTES
        .checked_sub(protected_bytes)
        .ok_or_else(wal_full)?;
    let cutoff = size.saturating_sub(WAL_RECENT_BYTES.min(budget));
    let mut retained = Vec::new();
    scan_wal(file, |entry, offset, line| {
        if offset >= cutoff || protected.contains_key(&entry.seq) {
            retained.extend_from_slice(line);
        }
        Ok(())
    })?;
    retained.extend_from_slice(append);
    publish_wal_file(root, "wal.ndjson", &retained)?;
    Ok(fs::metadata(root.join("wal.ndjson"))?)
}

impl JournalStore {
    /// Validate the full history before accepting work. Never discard malformed records.
    pub fn open(root_dir: impl Into<PathBuf>, clock: Arc<dyn Clock>) -> Result<Self> {
        let root = root_dir.into();
        ensure_private_dir(&root)?;
        ensure_private_dir(&root.join("backups"))?;
        let wal = root.join("wal.ndjson");
        let (_guard, mut file) = locked_wal(&root)?;
        set_private_file_permissions(&wal)?;
        recover_legacy_tail(&root, &mut file)?;
        let seq = scan_wal(&mut file, |_, _, _| Ok(()))?;
        discard_compaction_temp(&root)?;
        let mut metadata = file.metadata()?;
        if metadata.len() > WAL_MAX_BYTES {
            metadata = compact_wal(&root, &mut file, &[])?;
        }
        let cursor = WalCursor { metadata, seq };
        Ok(Self {
            root_dir: root,
            clock,
            workspace_id: None,
            cursor: Arc::new(Mutex::new(cursor)),
        })
    }

    pub(crate) fn bind_workspace(&mut self, root: &Path) -> Result<()> {
        let canonical = fs::canonicalize(root)?;
        self.workspace_id = Some(wingwalk_core::crypto::to_hex(
            &wingwalk_core::crypto::sha256(canonical.as_os_str().as_encoded_bytes()),
        ));
        Ok(())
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

    /// Append a private record or atomically rotate and append when the 16 MiB
    /// budget is reached. Records over 4 MiB are rejected before writing.
    pub fn append_wal(
        &self,
        session_id: &str,
        generation: u64,
        kind: WalEventKind,
    ) -> Result<WalEntry> {
        let mut cursor = self.cursor.lock().unwrap_or_else(|e| e.into_inner());
        let (_guard, mut file) = locked_wal(&self.root_dir)?;
        let metadata = file.metadata()?;
        let seq = if cursor.matches(&metadata) {
            cursor.seq
        } else {
            let actual = scan_wal(&mut file, |_, _, _| Ok(()))?;
            if actual < cursor.seq {
                return Err(RepairError::PolicyViolation("journal was truncated".into()));
            }
            actual
        };
        let entry = WalEntry {
            seq: seq
                .checked_add(1)
                .ok_or_else(|| RepairError::PolicyViolation("journal sequence exhausted".into()))?,
            workspace_id: self.workspace_id.clone(),
            timestamp_ms: self.clock.now_ms(),
            session_id: session_id.to_owned(),
            generation,
            kind,
        };
        let mut line = serde_json::to_vec(&entry)?;
        line.push(b'\n');
        if line.len() as u64 > WAL_RECORD_BYTES {
            return Err(RepairError::PolicyViolation(
                "journal record exceeds 4 MiB".into(),
            ));
        }
        let metadata = if metadata.len().saturating_add(line.len() as u64) > WAL_MAX_BYTES {
            compact_wal(&self.root_dir, &mut file, &line)?
        } else {
            // Sync intent before appending, then retire it after the data is durable.
            publish_wal_file(&self.root_dir, WAL_PENDING, &line)?;
            commit_pending(&self.root_dir, &file, &line)?;
            file.metadata()?
        };
        *cursor = WalCursor {
            metadata,
            seq: entry.seq,
        };
        Ok(entry)
    }

    pub fn read_wal(&self) -> Result<Vec<WalEntry>> {
        let mut entries = Vec::new();
        self.visit_wal(|entry| entries.push(entry))?;
        Ok(entries)
    }

    pub(crate) fn visit_wal(&self, mut visit: impl FnMut(WalEntry)) -> Result<()> {
        let mut cursor = self.cursor.lock().unwrap_or_else(|e| e.into_inner());
        let (_guard, mut file) = locked_wal(&self.root_dir)?;
        let seq = scan_wal(&mut file, |entry, _, _| {
            if self.workspace_id.is_none()
                || entry.workspace_id.is_none()
                || entry.workspace_id == self.workspace_id
            {
                visit(entry);
            }
            Ok(())
        })?;
        if seq < cursor.seq {
            return Err(RepairError::PolicyViolation("journal was truncated".into()));
        }
        *cursor = WalCursor {
            metadata: file.metadata()?,
            seq,
        };
        Ok(())
    }

    /// Admit up to 4,096 backups and 65,536 files across the journal, with
    /// 1 GiB of stored blobs and 64 MiB of metadata including 50% growth
    /// headroom. Identical files within a backup share a blob. Admission
    /// never removes older evidence and never runs during undo or recovery.
    pub fn create_streaming_backup(
        &self,
        session_id: &str,
        generation: u64,
        workspace_root: &Path,
        touched: &[String],
        patch_sha256: &str,
    ) -> Result<BackupManifest> {
        // Promotion holds the transaction lock, direct backup callers do
        // not. Serialize reservations independently until publication.
        let _admission = locked_file(&self.root_dir.join(".backup-admission.lock"))?;
        let mut budget = BackupBudget::available(&self.backups_dir())?;
        let available = budget.blobs;
        if touched.len() > MAX_BACKUP_FILES
            || touched.iter().fold(
                session_id.len().saturating_add(patch_sha256.len()),
                |total, path| total.saturating_add(path.len()),
            ) as u64
                > MAX_MANIFEST_BYTES
        {
            return Err(backup_full("manifest"));
        }
        let canon_ws = fs::canonicalize(workspace_root)?;
        let backup_id = format!("bk-{}-{}", self.clock.now_ms(), random_hex(6));
        let backup_dir = self.backups_dir().join(&backup_id);
        let blobs_dir = backup_dir.join("blobs");
        let mut sources = BTreeMap::new();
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
                    let len = meta.len();
                    if len > available {
                        return Err(backup_full("blob storage"));
                    }
                    let mut input = backup_source(&live_path, len)?;
                    let (read, digest) = hash_reader((&mut input).take(len))?;
                    check_backup_length(&mut input, read, len)?;
                    let blob_rel = format!("blobs/{digest}.blob");
                    if let std::collections::btree_map::Entry::Vacant(slot) =
                        sources.entry(digest.clone())
                    {
                        budget.charge(len, true)?;
                        slot.insert((rel, len));
                    }
                    files.push(BackupFileEntry {
                        rel_path: norm,
                        existed_before: true,
                        before_sha256: Some(digest),
                        before_mode: Some(workspace_mode(&input.metadata()?)?),
                        before_size: len,
                        backup_blob: Some(blob_rel),
                        applied_sha256: None,
                        applied_mode: None,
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
                        before_mode: None,
                        before_size: 0,
                        backup_blob: None,
                        applied_sha256: None,
                        applied_mode: None,
                        applied_deleted: false,
                    });
                }
                Err(e) => return Err(RepairError::Io(e)),
            }
        }

        let manifest = BackupManifest {
            schema_version: 4,
            state: BackupState::Prepared,
            verified: false,
            backup_id: backup_id.clone(),
            session_id: session_id.to_owned(),
            generation,
            owner_pid: std::process::id(),
            created_at_ms: self.clock.now_ms(),
            workspace_root: canon_ws,
            patch_sha256: patch_sha256.to_owned(),
            files,
        };
        let body = serde_json::to_vec_pretty(&manifest)?;
        if body.len() as u64 + 96 * manifest.files.len() as u64 + 1 > MAX_MANIFEST_BYTES {
            return Err(backup_full("manifest"));
        }
        budget.charge(body.len() as u64, false)?;

        // No blobs have been written yet. Exclusively create our directory
        // before arming cleanup so a collision cannot remove an older backup.
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&backup_dir)?;
        let mut dir_guard = TempDirGuard::new(backup_dir.clone());
        ensure_private_dir(&blobs_dir)?;
        for (digest, (rel, len)) in sources {
            let live_path = workspace_root.join(rel);
            if path_has_symlink_component(workspace_root, rel)
                || !canonical_path_within_root(&manifest.workspace_root, &live_path)
            {
                return Err(RepairError::ToctouViolation("backup source moved".into()));
            }
            let blob = blobs_dir.join(format!("{digest}.blob"));
            copy_private_exact(&live_path, &blob, len)?;
            if hash_file_streaming(&blob)?.1 != digest {
                return Err(RepairError::ToctouViolation(format!(
                    "workspace changed during backup: {}",
                    rel.display()
                )));
            }
        }
        self.write_manifest_bytes(&backup_dir, &body)?;
        sync_parent_dir(&self.backups_dir())?;
        dir_guard.disarm();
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
                    entry.applied_mode = Some(workspace_mode(&meta)?);
                    entry.applied_deleted = false;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    entry.applied_sha256 = None;
                    entry.applied_mode = None;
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
        manifest.state = BackupState::Applied;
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
        if path_has_symlink_component(
            &self.backups_dir(),
            &Path::new(backup_id).join("manifest.json"),
        ) {
            return Err(RepairError::PolicyViolation(
                "symlinked backup manifest".into(),
            ));
        }
        let raw = fs::read_to_string(&manifest_path)?;
        let manifest: BackupManifest = serde_json::from_str(&raw)?;
        if manifest.backup_id != backup_id || !manifest.has_valid_modes() {
            return Err(RepairError::PolicyViolation(format!(
                "invalid backup manifest: {backup_id}"
            )));
        }
        Ok(manifest)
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
            if entry.file_type()?.is_dir() && fs::symlink_metadata(&path).is_ok() {
                out.push(self.load_backup(&entry.file_name().to_string_lossy())?);
            }
        }
        out.sort_by(|a, b| b.created_at_ms.cmp(&a.created_at_ms));
        Ok(out)
    }

    /// Write-ahead intent. Both original and proposed digests are durable
    /// before the first rename. Each live digest then acts as a progress marker.
    pub(crate) fn apply_staged(
        &self,
        mut manifest: BackupManifest,
        staged_root: &Path,
        before: &BTreeMap<String, Option<String>>,
        verified: bool,
        validate_applied: impl FnOnce() -> Result<()>,
    ) -> Result<BackupManifest> {
        let backup_dir = self.backups_dir().join(&manifest.backup_id);
        let mut touched = Vec::new();
        for entry in &mut manifest.files {
            if before.get(&entry.rel_path) != Some(&entry.before_sha256) {
                return Err(RepairError::ToctouViolation(format!(
                    "workspace changed before backup: {}",
                    entry.rel_path
                )));
            }
            entry.applied_sha256 = checked_target(staged_root, &entry.rel_path)?.digest;
            entry.applied_mode = entry
                .applied_sha256
                .as_ref()
                .map(|_| entry.before_mode.unwrap_or(0o600));
            entry.applied_deleted = entry.applied_sha256.is_none();
            touched.push(entry.rel_path.clone());
        }
        if compute_staged_patch_digest(staged_root, &touched)? != manifest.patch_sha256 {
            return Err(RepairError::ToctouViolation(
                "approved patch changed during backup".into(),
            ));
        }
        manifest.state = BackupState::Applying;
        manifest.verified = verified;
        self.write_manifest_atomic(&backup_dir, &manifest)?;
        let result = (|| -> Result<()> {
            let root = &manifest.workspace_root;
            for entry in &manifest.files {
                let staged_path = staged_root.join(&entry.rel_path);
                let source = entry.applied_sha256.as_ref().map(|_| staged_path.as_path());
                replace_checked(
                    root,
                    &entry.rel_path,
                    source,
                    &TargetState {
                        digest: entry.before_sha256.clone(),
                        mode: entry.before_mode,
                    },
                    &entry.applied_sha256,
                    entry.applied_mode,
                )?;
            }
            if compute_staged_patch_digest(root, &touched)? != manifest.patch_sha256 {
                return Err(RepairError::ToctouViolation(
                    "live bytes differ from approved patch".into(),
                ));
            }
            validate_applied()?;
            self.append_wal(
                &manifest.session_id,
                manifest.generation,
                WalEventKind::Promoted {
                    backup_id: manifest.backup_id.clone(),
                    patch_sha256: manifest.patch_sha256.clone(),
                },
            )?;
            manifest.state = BackupState::Applied;
            self.write_manifest_atomic(&backup_dir, &manifest)
        })();
        if let Err(err) = result {
            let id = &manifest.backup_id;
            // A sync failure after rename may have left a committed manifest.
            // Read the authoritative state before considering any rollback.
            match self.load_backup(id)?.state {
                BackupState::Applying => self.recover_one(id)?,
                _ => {
                    return Err(RepairError::PolicyViolation(format!(
                        "backed up as {id}, commit durability uncertain: {err}"
                    )));
                }
            }
            return Err(err);
        }
        Ok(manifest)
    }

    fn recover_one(&self, id: &str) -> Result<()> {
        if let UndoOutcome::Conflict { conflicting_paths } =
            self.restore_backup_internal(id, false, true)?
        {
            return Err(RepairError::UndoConflict(format!(
                "unfinished transaction {id} needs manual recovery; files preserved: {}",
                conflicting_paths.join(", ")
            )));
        }
        Ok(())
    }

    /// Under the transaction lock, reconcile interrupted operations first. Only
    /// confirmed, non-reverted backups of this workspace can populate history.
    pub(crate) fn recover_workspace(&self, root: &Path) -> Result<(u64, Vec<BackupManifest>)> {
        self.workspace_backups(root, true)
    }

    /// A history read must never resume a transaction as a side effect.
    pub(crate) fn workspace_backups(
        &self,
        root: &Path,
        recover: bool,
    ) -> Result<(u64, Vec<BackupManifest>)> {
        let canonical = fs::canonicalize(root)?;
        let mut manifests = self.list_backups()?;
        manifests.retain(|m| m.workspace_root == canonical);
        let mut legacy = BTreeMap::new();
        let mut generation = 0;
        self.visit_wal(|entry| {
            generation = generation.max(entry.generation);
            match entry.kind {
                WalEventKind::Promoted { backup_id, .. } => {
                    legacy.insert(backup_id, true);
                }
                WalEventKind::Reverted { backup_id, .. } => {
                    legacy.insert(backup_id, false);
                }
                _ => {}
            }
        })?;
        for manifest in &manifests {
            generation = generation.max(manifest.generation);
            if recover && manifest.state.unfinished() {
                self.recover_one(&manifest.backup_id)?;
            }
        }
        manifests.retain(|m| {
            m.state == BackupState::Applied
                || (m.state == BackupState::Legacy && legacy.get(&m.backup_id) == Some(&true))
        });
        manifests.sort_by(|a, b| {
            (b.created_at_ms, b.generation, &b.backup_id).cmp(&(
                a.created_at_ms,
                a.generation,
                &a.backup_id,
            ))
        });
        Ok((generation, manifests))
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
        let _transaction = transaction_lock(self.root_dir())?;
        self.restore_backup_internal(backup_id, force, true)
    }

    /// Recheck the entire approved record under the promotion lock and hold
    /// the backup lease through restore, independently of session residency.
    pub(crate) fn restore_retained(
        &self,
        root: &Path,
        expected: &BackupManifest,
    ) -> Result<UndoOutcome> {
        let _transaction = transaction_lock(self.root_dir())?;
        validate_backup_id(&expected.backup_id)?;
        let _lease = crate::gc::backup_lease(&self.backups_dir().join(&expected.backup_id), false)?;
        let (_, applied) = self.workspace_backups(root, false)?;
        if !applied.contains(expected) || expected.files.is_empty() {
            return Err(RepairError::PolicyViolation(
                "restore selection changed or expired".into(),
            ));
        }
        self.restore_backup_internal(&expected.backup_id, false, true)
    }

    fn restore_backup_internal(
        &self,
        backup_id: &str,
        force: bool,
        check_three_way: bool,
    ) -> Result<UndoOutcome> {
        let mut manifest = self.load_backup(backup_id)?;
        let resuming = manifest.state.unfinished();
        if check_three_way && manifest.state == BackupState::Reverted {
            return Err(RepairError::PolicyViolation(
                "backup already reverted".into(),
            ));
        }
        let backup_dir = self.backups_dir().join(&manifest.backup_id);
        let canon_blobs_dir = fs::canonicalize(backup_dir.join("blobs")).ok();
        let canon_ws = fs::canonicalize(&manifest.workspace_root)?;

        // Pass 1 (strict read-only pre-flight): validate every target path, 3-way conflict state,
        // `blob_rel` containment under `blobs/`, symlink absence, AND blob SHA-256 integrity
        // BEFORE mutating a single workspace file (prevents partial half-reverted corruption!).
        let mut conflicts = Vec::new();
        let mut expected = Vec::new();
        let mut verified_blobs: Vec<Option<PathBuf>> = Vec::with_capacity(manifest.files.len());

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

            let current = checked_target(&manifest.workspace_root, &entry.rel_path)?;
            let applied = (entry.applied_deleted || entry.applied_sha256.is_some())
                && current.matches(&entry.applied_sha256, entry.applied_mode);
            let already_restored =
                resuming && current.matches(&entry.before_sha256, entry.before_mode);
            if check_three_way && !force && !applied && !already_restored {
                conflicts.push(entry.rel_path.clone());
            }
            expected.push(current);
            if entry.existed_before != entry.before_sha256.is_some() {
                return Err(RepairError::PolicyViolation(
                    "inconsistent backup metadata".into(),
                ));
            }

            if entry.existed_before {
                let Some(ref blob_rel) = entry.backup_blob else {
                    return Err(RepairError::ToctouViolation(format!(
                        "missing backup blob for pre-existing file `{}`",
                        entry.rel_path
                    )));
                };
                let blob_rel_path = Path::new(blob_rel);
                validate_rel_path(blob_rel_path)?;
                let norm_blob = normalize_rel_path(blob_rel_path);
                if !norm_blob.starts_with("blobs/") {
                    return Err(RepairError::PolicyViolation(format!(
                        "blocked backup blob outside blobs/ dir: `{blob_rel}`"
                    )));
                }
                if path_has_symlink_component(&backup_dir, blob_rel_path) {
                    return Err(RepairError::PolicyViolation(format!(
                        "blocked symlinked backup blob: `{blob_rel}`"
                    )));
                }
                let blob_path = backup_dir.join(blob_rel_path);
                let Some(ref c_blobs) = canon_blobs_dir else {
                    return Err(RepairError::ToctouViolation(format!(
                        "backup blobs directory missing on disk for `{}`",
                        entry.rel_path
                    )));
                };
                if !canonical_path_within_root(c_blobs, &blob_path) {
                    return Err(RepairError::PolicyViolation(format!(
                        "blocked backup blob escape outside blobs/: `{blob_rel}`"
                    )));
                }
                let blob_meta = fs::symlink_metadata(&blob_path).map_err(|_| {
                    RepairError::ToctouViolation(format!(
                        "backup blob missing on disk for `{}`",
                        entry.rel_path
                    ))
                })?;
                if blob_meta.file_type().is_symlink() || !blob_meta.is_file() {
                    return Err(RepairError::PolicyViolation(format!(
                        "blocked non-regular backup blob for `{}`",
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
                verified_blobs.push(Some(blob_path));
            } else {
                verified_blobs.push(None);
            }
        }

        if check_three_way && !force && !conflicts.is_empty() {
            return Ok(UndoOutcome::Conflict {
                conflicting_paths: conflicts,
            });
        }

        // Persist restore intent first. On recovery, paths already at their
        // original digest are skipped. A third digest is always a conflict.
        if check_three_way && !resuming {
            manifest.state = BackupState::Reverting;
            self.write_manifest_atomic(&backup_dir, &manifest)?;
        }
        let mut restored_files = Vec::new();
        let mut removed_created_files = Vec::new();
        for ((entry, blob), current) in manifest.files.iter().zip(verified_blobs).zip(expected) {
            if current.matches(&entry.before_sha256, entry.before_mode) {
                continue;
            }
            replace_checked(
                &manifest.workspace_root,
                &entry.rel_path,
                blob.as_deref(),
                &current,
                &entry.before_sha256,
                // A legacy manifest cannot tell us a missing file's previous
                // permissions. Keep existing rwx bits or restore privately.
                entry.before_mode.or(current.mode),
            )?;
            if entry.existed_before {
                restored_files.push(entry.rel_path.clone());
            } else {
                removed_created_files.push(entry.rel_path.clone());
            }
        }

        if check_three_way {
            self.append_wal(
                &manifest.session_id,
                manifest.generation,
                WalEventKind::Reverted {
                    backup_id: backup_id.to_owned(),
                    forced: force,
                },
            )?;
            manifest.state = BackupState::Reverted;
            self.write_manifest_atomic(&backup_dir, &manifest)?;
        }
        Ok(UndoOutcome::Restored {
            restored_files,
            removed_created_files,
        })
    }

    fn write_manifest_atomic(&self, backup_dir: &Path, manifest: &BackupManifest) -> Result<()> {
        self.write_manifest_bytes(backup_dir, &serde_json::to_vec_pretty(manifest)?)
    }

    fn write_manifest_bytes(&self, backup_dir: &Path, body: &[u8]) -> Result<()> {
        let tmp = backup_dir.join(format!(".manifest-tmp-{}.json", random_hex(6)));
        let mut tmp_guard = TempFileGuard::new(tmp.clone());
        write_private_file(&tmp, body)?;
        let dest = backup_dir.join("manifest.json");
        fs::rename(&tmp, &dest)?;
        tmp_guard.disarm();
        set_private_file_permissions(&dest)?;
        sync_parent_dir(backup_dir)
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
    copy_private_exact(src, dst, fs::symlink_metadata(src)?.len())
}

fn backup_source(src: &Path, expected: u64) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use rustix::fs::OFlags;
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32);
    }
    let file = opts.open(src)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() != expected {
        return Err(RepairError::ToctouViolation("backup source changed".into()));
    }
    Ok(file)
}

fn check_backup_length(file: &mut File, read: u64, expected: u64) -> Result<()> {
    if read != expected || file.read(&mut [0])? != 0 {
        return Err(RepairError::ToctouViolation(
            "backup source length changed".into(),
        ));
    }
    Ok(())
}

fn copy_private_exact(src: &Path, dst: &Path, len: u64) -> Result<()> {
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
    let mut tmp_guard = TempFileGuard::new(tmp.clone());

    let mut reader = backup_source(src, len)?;
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut writer = opts.open(&tmp)?;
    let copied = std::io::copy(&mut (&mut reader).take(len), &mut writer)?;
    check_backup_length(&mut reader, copied, len)?;
    writer.sync_all()?;
    drop(writer);
    fs::rename(&tmp, dst)?;
    tmp_guard.disarm();
    set_private_file_permissions(dst)?;
    sync_parent_dir(parent)
}

fn workspace_mode(meta: &fs::Metadata) -> Result<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o7777;
        if mode > 0o777 {
            return Err(RepairError::PolicyViolation(
                "unsupported special file mode".into(),
            ));
        }
        Ok(mode)
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        Err(RepairError::PolicyViolation(
            "workspace modes unavailable".into(),
        ))
    }
}

#[derive(PartialEq, Eq, Default)]
struct TargetState {
    digest: Option<String>,
    mode: Option<u32>,
}

impl TargetState {
    fn matches(&self, digest: &Option<String>, mode: Option<u32>) -> bool {
        self.digest == *digest && (mode.is_none() || self.mode == mode)
    }
}

fn checked_target(root: &Path, name: &str) -> Result<TargetState> {
    let rel = Path::new(name);
    validate_rel_path(rel)?;
    let path = root.join(rel);
    if path_has_symlink_component(root, rel)
        || !canonical_path_within_root(&fs::canonicalize(root)?, &path)
    {
        return Err(RepairError::PolicyViolation(format!(
            "blocked unsafe transaction path: {name}"
        )));
    }
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.is_file() => Ok(TargetState {
            digest: Some(hash_file_streaming(&path)?.1),
            mode: Some(workspace_mode(&meta)?),
        }),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(TargetState::default()),
        Ok(_) => Err(RepairError::PolicyViolation(format!(
            "expected regular transaction target: {name}"
        ))),
        Err(err) => Err(err.into()),
    }
}

fn replace_checked(
    root: &Path,
    name: &str,
    source: Option<&Path>,
    before: &TargetState,
    after: &Option<String>,
    mode: Option<u32>,
) -> Result<()> {
    let check_current = || -> Result<()> {
        if checked_target(root, name)? != *before {
            return Err(RepairError::ToctouViolation(format!(
                "concurrent edit preserved: {name}"
            )));
        }
        Ok(())
    };
    check_current()?;
    let dst = root.join(name);
    if let Some(source) = source {
        copy_workspace(
            source,
            &dst,
            mode.unwrap_or(0o600),
            |temp| {
                if Some(hash_file_streaming(temp)?.1) != *after {
                    return Err(RepairError::ToctouViolation(format!(
                        "source changed during transfer: {name}"
                    )));
                }
                Ok(())
            },
            check_current,
        )
    } else {
        fs::remove_file(&dst)?;
        sync_parent_dir(dst.parent().unwrap_or(root))
    }
}

/// Streaming atomic replacement of a workspace file via sibling temp file + `sync_all` + `rename`.
pub fn stream_copy_atomic_workspace(src: &Path, dst: &Path) -> Result<()> {
    let mode = match fs::symlink_metadata(dst) {
        Ok(meta) if meta.is_file() => workspace_mode(&meta)?,
        Ok(_) => {
            return Err(RepairError::PolicyViolation(
                "non-regular copy target".into(),
            ));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => 0o600,
        Err(err) => return Err(err.into()),
    };
    copy_workspace(src, dst, mode, |_| Ok(()), || Ok(()))
}

fn copy_workspace(
    src: &Path,
    dst: &Path,
    mode: u32,
    validate: impl FnOnce(&Path) -> Result<()>,
    check_current: impl FnOnce() -> Result<()>,
) -> Result<()> {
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
    let mut tmp_guard = TempFileGuard::new(tmp.clone());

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
    validate(&tmp)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        writer.set_permissions(fs::Permissions::from_mode(mode))?;
        if workspace_mode(&writer.metadata()?)? != mode {
            return Err(RepairError::PolicyViolation(
                "cannot preserve workspace mode".into(),
            ));
        }
    }
    writer.sync_all()?;
    drop(writer);
    check_current()?;
    fs::rename(&tmp, dst)?;
    tmp_guard.disarm();
    sync_parent_dir(parent)
}

pub(crate) fn sync_parent_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}
