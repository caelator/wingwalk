#![forbid(unsafe_code)]

//! Workspace repair, Myers unified diff engine, SHA-256 Merkle tree snapshotter,
//! generation-fenced [`WorkspaceActor`], durable WAL & streaming disk backup journal,
//! startup orphan GC, and clean-room GitHub hygiene audit (`L2` crate).

pub mod actor;
pub mod diff;
pub mod error;
pub mod gc;
pub mod hygiene;
pub mod journal;
pub mod merkle;
pub mod policy;

pub use actor::{
    ExplainState, FinalizeStagingInput, MAX_ACTOR_SESSIONS, MAX_DIFF_TEXT_BYTES, RepairState,
    RepoIdentity, RunGeneration, SessionSnapshot, StagedPatchSummary, StagingLease,
    VerificationJob, VerificationResult, WorkspaceActor, WorkspaceActorHandle,
};
pub use diff::{
    DEFAULT_CONTEXT_LINES, DEFAULT_PREVIEW_CAP_BYTES, DiffClassificationContext, FileDiffInput,
    PatchDiffBundle, compute_patch_bundle, compute_unified_diff, parse_unified_diff_lines,
};
pub use error::{RepairError, Result};
pub use gc::{
    DEFAULT_BACKUP_TTL_MS, GcReport, ProcessLiveness, SystemProcessLiveness, WORKTREE_OWNER_FILE,
    WorktreeOwnerMarker, gc_orphaned_worktrees_and_backups,
};
pub use hygiene::{PrePushAudit, audit_repo_for_github_push, scan_text_for_hygiene};
pub use journal::{
    BackupFileEntry, BackupManifest, BackupState, JournalStore, UndoOutcome, WalEntry,
    WalEventKind, stream_copy_atomic_workspace, stream_copy_private_atomic,
};
pub use merkle::{
    FileDigestEntry, MerkleSnapshot, SnapshotDiff, SnapshotEntryKind, compute_staged_patch_digest,
    diff_merkle_snapshots, hash_file_streaming, snapshot_git_control, snapshot_merkle_tree,
};
pub use policy::{
    MacOsBundleTarget, RepairPolicy, canonical_path_within_root, enforce_extension_policy,
    is_blocked_sensitive_path, normalize_rel_path, path_has_symlink_component, safe_git_command,
    shell_quote_argv, validate_rel_path,
};
