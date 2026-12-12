#![forbid(unsafe_code)]

//! Algebraic, generation-fenced [`WorkspaceActor`] and async [`WorkspaceActorHandle`].
//!
//! Replaces the 5 fragmented parallel maps (`explains`, `repairs`, `staged`, `backups`, `controls`)
//! and private `OwnedRuntime` with a single-owner actor running on an injected Tokio `Handle`,
//! monotonic [`RunGeneration`] fencing against stale task overwrites, and durable WAL + disk backups.

mod verification;
use verification::{LiveInputs, verify_copy};

use crate::diff::{
    DiffClassificationContext, FileDiffInput, PatchDiffBundle, compute_patch_bundle,
};
use crate::error::{RepairError, Result};
use crate::gc::{
    DEFAULT_BACKUP_TTL_MS, GcReport, ProcessLiveness, SystemProcessLiveness, WORKTREE_OWNER_FILE,
    WorktreeOwnerMarker, gc_orphaned_worktrees_and_backups, resolve_git_worktrees_dir,
};
use crate::journal::{BackupManifest, JournalStore, UndoOutcome, WalEventKind, transaction_lock};
use crate::merkle::{
    MerkleSnapshot, compute_staged_patch_digest, diff_merkle_snapshots, hash_file_streaming,
    snapshot_merkle_tree,
};
use crate::policy::{
    RepairPolicy, canonical_path_within_root, enforce_extension_policy, path_has_symlink_component,
    safe_git_command, validate_rel_path,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot, watch};
use wingwalk_auth::{SignedHeadProof, verify_git_signed_head};
use wingwalk_core::Clock;
use wingwalk_core::crypto::{ct_eq, random_hex};
use wingwalk_protocol::{
    ApprovalGateKind, ApprovalViewModel, AuthTier, CanonicalProblemId, CouncilProgress,
    MurderboardObjection, RiskTier,
};
use wingwalk_sandbox::{
    EphemeralSandbox, SandboxContext, StreamingWatchdog, confined_build_command,
    create_private_dir_unique, run_command_streaming, write_private_file,
};

/// Maximum retained session records inside a [`WorkspaceActor`] before evicting inactive ones.
pub const MAX_ACTOR_SESSIONS: usize = 256;

/// Maximum per-file byte size loaded into RAM for text Myers diff generation (larger or binary
/// files emit a bounded hash summary instead of spiking RSS).
pub const MAX_DIFF_TEXT_BYTES: u64 = 2 * 1024 * 1024;

/// Monotonic generation token fencing every background explain/repair task against stale overwrites.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct RunGeneration(pub u64);

/// Cached git repository identity (computed once at startup or on explicit refresh).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoIdentity {
    pub workspace_root: PathBuf,
    pub is_git_repo: bool,
    pub branch: Option<String>,
    pub head_oid: Option<String>,
}

/// Algebraic explain lifecycle state for one canonical problem session.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ExplainState {
    #[default]
    Idle,
    Running {
        generation: RunGeneration,
        started_at_ms: u64,
        progress: Option<CouncilProgress>,
    },
    Diagnosed {
        generation: RunGeneration,
        headline: String,
        summary: String,
        murderboard_blocked: bool,
        objections: Vec<MurderboardObjection>,
        completed_at_ms: u64,
    },
    Failed {
        generation: RunGeneration,
        error: String,
        failed_at_ms: u64,
    },
}

/// Serializable summary of a staged patch waiting for human approval.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedPatchSummary {
    pub patch_sha256: String,
    pub touched_files: Vec<String>,
    pub preview_diff: String,
    pub diff_truncated: bool,
    pub risk_tier: RiskTier,
    pub isolated_worktree: bool,
    pub worktree_verify_passed: Option<bool>,
}

/// Algebraic repair lifecycle state for one canonical problem session.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum RepairState {
    #[default]
    Idle,
    Staging {
        generation: RunGeneration,
        started_at_ms: u64,
    },
    AwaitingApproval {
        generation: RunGeneration,
        staged: StagedPatchSummary,
        approval_vm: Box<ApprovalViewModel>,
    },
    Promoting {
        generation: RunGeneration,
        backup_id: String,
        patch_sha256: String,
    },
    Applied {
        generation: RunGeneration,
        backup_id: String,
        patch_sha256: String,
        files_modified: Vec<String>,
        verified: bool,
        can_revert: bool,
    },
    Reverted {
        generation: RunGeneration,
        backup_id: String,
    },
    Rejected {
        generation: RunGeneration,
        reason: String,
    },
    Failed {
        generation: RunGeneration,
        error: String,
    },
}

/// Public snapshot of a single canonical problem session owned by [`WorkspaceActor`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSnapshot {
    pub session_id: CanonicalProblemId,
    pub explain: ExplainState,
    pub repair: RepairState,
}

/// Handle to a prepared staging workspace where an AI patch can be written safely before
/// [`WorkspaceActor::finalize_staging`] inspects, diffs, and gates it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagingLease {
    pub session_id: CanonicalProblemId,
    pub generation: RunGeneration,
    pub patch_root: PathBuf,
    pub isolated_worktree: bool,
}

/// Metadata supplied by the caller/council when finalizing a staged patch into `AwaitingApproval`.
#[derive(Clone, Debug)]
pub struct FinalizeStagingInput {
    pub headline: String,
    pub summary: String,
    pub auth_tier: AuthTier,
    pub gate_kind: ApprovalGateKind,
    pub murderboard_blocked: bool,
    pub murderboard_objections: Vec<MurderboardObjection>,
    pub questions_for_user: Vec<String>,
    pub commands_to_run: Vec<String>,
    pub worktree_verify_passed: Option<bool>,
}

impl Default for FinalizeStagingInput {
    fn default() -> Self {
        Self {
            headline: "Proposed repair patch".into(),
            summary: String::new(),
            auth_tier: AuthTier::HardwareKeyStrict,
            gate_kind: ApprovalGateKind::LivePromote,
            murderboard_blocked: false,
            murderboard_objections: Vec::new(),
            questions_for_user: Vec::new(),
            commands_to_run: Vec::new(),
            worktree_verify_passed: None,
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
    fn create(workspace_root: &Path, clock: &dyn Clock) -> Result<Self> {
        let parent_dir = create_private_dir_unique(&std::env::temp_dir(), "wt")?;
        let pid = std::process::id();
        let wt_name = format!("wingwalk-wt-{pid}-{}", random_hex(4));
        let dir = parent_dir.join(&wt_name);
        let out = safe_git_command(workspace_root)
            .args(["worktree", "add", "--detach"])
            .arg(&dir)
            .arg("HEAD")
            .output()?;
        if !out.status.success() {
            let _ = fs::remove_dir_all(&parent_dir);
            return Err(RepairError::CommandFailed {
                cmd: "git worktree add".into(),
                code: out.status.code().unwrap_or(-1),
                stderr: String::from_utf8_lossy(&out.stderr).trim().to_owned(),
            });
        }

        // Own cleanup before writing metadata. If registration fails, don't
        // admit a staging tree that could never be reclaimed after a crash.
        let guard = Self {
            workspace_root: workspace_root.to_path_buf(),
            parent_dir,
            path: dir,
        };
        let marker = WorktreeOwnerMarker {
            pid,
            created_at_ms: clock.now_ms(),
            workspace_root: fs::canonicalize(workspace_root)?,
        };
        let admin_dir = resolve_git_worktrees_dir(workspace_root)
            .map(|root| root.join(&wt_name))
            .filter(|dir| fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir()))
            .ok_or_else(|| RepairError::PolicyViolation("unregistered staging worktree".into()))?;
        write_private_file(
            &admin_dir.join(WORKTREE_OWNER_FILE),
            &serde_json::to_vec(&marker)?,
        )?;
        Ok(guard)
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
    _sandbox: EphemeralSandbox,
}

impl StagingDirGuard {
    fn copy_workspace(workspace_root: &Path) -> Result<Self> {
        let sandbox = EphemeralSandbox::new("stage")?;
        let path = sandbox.path().join("tree");
        fs::create_dir(&path)?;
        copy_dir_filtered(workspace_root, &path, true)?;
        Ok(Self {
            path,
            _sandbox: sandbox,
        })
    }
}

fn copy_dir_filtered(src: &Path, dst: &Path, at_root: bool) -> Result<()> {
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        let ft = entry.file_type()?;
        if crate::merkle::excluded_from_staging(&name, ft.is_dir(), at_root) {
            continue;
        }
        if ft.is_symlink() {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst.join(&name);
        if ft.is_dir() {
            fs::create_dir_all(&dst_path)?;
            copy_dir_filtered(&src_path, &dst_path, false)?;
        } else if ft.is_file() {
            fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

/// Approved verification runs outside the actor and is bound to one immutable lease.
pub struct VerificationJob {
    session_id: CanonicalProblemId,
    generation: RunGeneration,
    patch_root: PathBuf,
    patch_sha256: String,
    snapshot: (String, String),
    live_inputs: Arc<LiveInputs>,
    commands: Vec<Vec<String>>,
    cancel: watch::Receiver<bool>,
}

/// A successful proof can only be constructed by executing a verification job.
pub struct VerificationResult {
    job: VerificationJob,
    passed: bool,
}

fn snapshot_identity(root: &Path) -> Result<(String, String)> {
    let tree = snapshot_merkle_tree(root)?;
    Ok((tree.root_hash, tree.git_control_hash))
}

async fn run_check(root: &Path, argv: &[String], cancel: watch::Receiver<bool>) -> Result<bool> {
    let binary = argv
        .first()
        .filter(|arg| !arg.trim().is_empty())
        .ok_or_else(|| {
            RepairError::PolicyViolation("verify/build command argv must be non-empty".into())
        })?;
    let bin = resolve_command_binary(binary)?;
    let args: Vec<OsString> = argv[1..].iter().map(OsString::from).collect();
    let sb = EphemeralSandbox::new("verify")?;
    let mut cmd = confined_build_command(&SandboxContext::new(), &bin, root, sb.path(), &args)?;
    // Seatbelt allows writes beneath tmp, not the sandbox's sibling home.
    // Keep tools' user caches private without giving a check access to the
    // launcher's shared build output directory.
    let home = sb.path().join("tmp/home");
    wingwalk_sandbox::ensure_private_dir(&home)?;
    cmd.env("HOME", &home)
        .env("XDG_CACHE_HOME", home.join(".cache"))
        .env_remove("CARGO_TARGET_DIR");
    let (code, _, _) = run_command_streaming(
        cmd,
        None,
        StreamingWatchdog::default(),
        cancel,
        Arc::default(),
        |_| {},
    )
    .await?;
    Ok(code == 0)
}

impl VerificationJob {
    pub async fn run(self) -> Result<VerificationResult> {
        let passed = verify_copy(
            &self.patch_root,
            &self.snapshot,
            Some(&self.live_inputs),
            &self.commands,
            self.cancel.clone(),
        )
        .await?;
        Ok(VerificationResult { job: self, passed })
    }
}

struct ActiveStaging {
    generation: RunGeneration,
    patch_root: PathBuf,
    isolation_guard: Option<IsolationGuard>,
    before_snapshot: MerkleSnapshot,
    live_inputs: Option<Arc<LiveInputs>>,
    /// When running in-place (`!isolated_worktree`), pre-existing files are backed up to disk
    /// BEFORE mutation so reject can restore even `> 2 MiB` files without ever deleting them!
    in_place_backup_id: Option<String>,
    /// Finalized staged file list and digest once `finalize_staging` succeeds.
    touched: Vec<String>,
    patch_sha256: Option<String>,
    /// Pre-approval live workspace SHA-256 digests (`None` if file did not exist) recorded during
    /// `finalize_staging` so `approve_and_promote` detects concurrent live edits (TOCTOU).
    live_before_digests: BTreeMap<String, Option<String>>,
    /// Recorded verification result for the staged patch (NEVER assumed `true`!).
    worktree_verify_passed: Option<bool>,
    snapshot: Option<(String, String)>,
    approved_verification: bool,
    cancel_tx: watch::Sender<bool>,
}

struct SessionRecord {
    session_id: CanonicalProblemId,
    explain: ExplainState,
    explain_cancel: Option<watch::Sender<bool>>,
    repair: RepairState,
    staging: Option<ActiveStaging>,
    recovered_undo: Option<fs::File>,
}

impl SessionRecord {
    fn new(session_id: CanonicalProblemId) -> Self {
        Self {
            session_id,
            explain: ExplainState::Idle,
            explain_cancel: None,
            repair: RepairState::Idle,
            staging: None,
            recovered_undo: None,
        }
    }

    fn snapshot(&self) -> SessionSnapshot {
        SessionSnapshot {
            session_id: self.session_id.clone(),
            explain: self.explain.clone(),
            repair: self.repair.clone(),
        }
    }
}

/// Single-owner workspace state machine with algebraic session states, monotonic generation
/// fencing, durable WAL + streaming disk backups, and startup orphan GC.
pub struct WorkspaceActor {
    policy: RepairPolicy,
    journal: JournalStore,
    clock: Arc<dyn Clock>,
    next_gen: u64,
    repo_identity: RepoIdentity,
    sessions: BTreeMap<String, SessionRecord>,
}

impl Drop for WorkspaceActor {
    fn drop(&mut self) {
        for rec in self.sessions.values() {
            if let Some(tx) = &rec.explain_cancel {
                let _ = tx.send(true);
            }
            if let Some(staging) = &rec.staging {
                let _ = staging.cancel_tx.send(true);
            }
        }
    }
}

impl WorkspaceActor {
    /// Initializes a [`WorkspaceActor`], opens its durable [`JournalStore`], and caches [`RepoIdentity`].
    pub fn new(
        policy: RepairPolicy,
        journal_dir: impl Into<PathBuf>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self> {
        let mut journal = JournalStore::open(journal_dir, clock.clone())?;
        journal.bind_workspace(&policy.workspace_root)?;
        let _transaction = transaction_lock(journal.root_dir())?;
        let (next_gen, backups) = journal.recover_workspace(&policy.workspace_root)?;
        let mut sessions = BTreeMap::new();
        for backup in backups {
            if sessions.len() == MAX_ACTOR_SESSIONS {
                break;
            }
            let id = CanonicalProblemId::parse(&backup.session_id)?;
            let mut rec = SessionRecord::new(id);
            rec.recovered_undo = Some(crate::gc::backup_lease(
                &journal.backups_dir().join(&backup.backup_id),
                false,
            )?);
            rec.repair = RepairState::Applied {
                generation: RunGeneration(backup.generation),
                backup_id: backup.backup_id,
                patch_sha256: backup.patch_sha256,
                verified: backup.verified,
                can_revert: !backup.files.is_empty(),
                files_modified: backup.files.into_iter().map(|f| f.rel_path).collect(),
            };
            sessions.entry(backup.session_id).or_insert(rec);
        }
        let repo_identity = probe_repo_identity(&policy.workspace_root);
        Ok(Self {
            policy,
            journal,
            clock,
            next_gen,
            repo_identity,
            sessions,
        })
    }

    /// Runs startup orphan-worktree and expired-backup GC using the actor's workspace, journal, and clock.
    pub fn run_startup_gc(
        &self,
        backup_ttl_ms: Option<u64>,
        liveness: Option<&dyn ProcessLiveness>,
    ) -> Result<GcReport> {
        let default_liveness = SystemProcessLiveness;
        let checker = liveness.unwrap_or(&default_liveness);
        gc_orphaned_worktrees_and_backups(
            &self.policy.workspace_root,
            self.journal.root_dir(),
            backup_ttl_ms.unwrap_or(DEFAULT_BACKUP_TTL_MS),
            self.clock.as_ref(),
            checker,
        )
    }

    #[must_use]
    pub fn policy(&self) -> &RepairPolicy {
        &self.policy
    }

    #[must_use]
    pub fn journal(&self) -> &JournalStore {
        &self.journal
    }

    #[must_use]
    pub fn repo_identity(&self) -> &RepoIdentity {
        &self.repo_identity
    }

    /// Refreshes cached [`RepoIdentity`] explicitly (e.g. after commit or branch switch).
    pub fn refresh_repo_identity(&mut self) -> RepoIdentity {
        self.repo_identity = probe_repo_identity(&self.policy.workspace_root);
        self.repo_identity.clone()
    }

    #[must_use]
    pub fn session_snapshot(&self, session_id: &CanonicalProblemId) -> Option<SessionSnapshot> {
        self.sessions
            .get(session_id.as_str())
            .map(SessionRecord::snapshot)
    }

    #[must_use]
    pub fn all_sessions(&self) -> Vec<SessionSnapshot> {
        self.sessions
            .values()
            .map(SessionRecord::snapshot)
            .collect()
    }

    fn alloc_gen(&mut self) -> RunGeneration {
        self.next_gen = self.next_gen.saturating_add(1);
        RunGeneration(self.next_gen)
    }

    fn ensure_session(&mut self, session_id: &CanonicalProblemId) -> Result<&mut SessionRecord> {
        if !self.sessions.contains_key(session_id.as_str())
            && self.sessions.len() >= MAX_ACTOR_SESSIONS
        {
            // Evict one inactive session (preferring sessions with no active staging or running explain).
            let evict_key = self
                .sessions
                .iter()
                .filter(|(_, rec)| {
                    rec.staging.is_none()
                        && !matches!(rec.explain, ExplainState::Running { .. })
                        && !matches!(
                            rec.repair,
                            RepairState::Staging { .. }
                                | RepairState::AwaitingApproval { .. }
                                | RepairState::Promoting { .. }
                        )
                })
                .map(|(k, _)| k.clone())
                .next();
            if let Some(k) = evict_key {
                self.sessions.remove(&k);
            } else {
                return Err(RepairError::PolicyViolation(
                    "all repair sessions are active".into(),
                ));
            }
        }
        Ok(self
            .sessions
            .entry(session_id.as_str().to_owned())
            .or_insert_with(|| SessionRecord::new(session_id.clone())))
    }

    /// Starts a new explain run for `session_id`, cancelling any previous explain generation
    /// and returning `(RunGeneration, watch::Receiver<bool>)`.
    pub fn start_explain(
        &mut self,
        session_id: &CanonicalProblemId,
    ) -> Result<(RunGeneration, watch::Receiver<bool>)> {
        let generation = self.alloc_gen();
        let now_ms = self.clock.now_ms();
        let (tx, rx) = watch::channel(false);
        let rec = self.ensure_session(session_id)?;
        if let Some(prev) = rec.explain_cancel.replace(tx) {
            let _ = prev.send(true);
        }
        rec.explain = ExplainState::Running {
            generation,
            started_at_ms: now_ms,
            progress: None,
        };
        Ok((generation, rx))
    }

    /// Cancels active work and releases staging resources without deleting durable backups.
    pub fn cancel_session(&mut self, session_id: &CanonicalProblemId) -> Result<()> {
        if let Some(generation) = self
            .sessions
            .get(session_id.as_str())
            .and_then(|rec| rec.staging.as_ref())
            .map(|lease| lease.generation)
        {
            self.reject_repair(session_id, generation, "session canceled")?;
        }
        if let Some(rec) = self.sessions.remove(session_id.as_str())
            && let Some(tx) = rec.explain_cancel
        {
            let _ = tx.send(true);
        }
        Ok(())
    }

    /// Updates live explain progress, rejecting stale generations.
    pub fn update_explain_progress(
        &mut self,
        session_id: &CanonicalProblemId,
        expected_gen: RunGeneration,
        progress: CouncilProgress,
    ) -> Result<()> {
        let rec = self
            .sessions
            .get_mut(session_id.as_str())
            .ok_or_else(|| RepairError::SessionNotFound(session_id.as_str().to_owned()))?;
        match &mut rec.explain {
            ExplainState::Running {
                generation,
                progress: slot,
                ..
            } => {
                if *generation != expected_gen {
                    return Err(RepairError::StaleGeneration {
                        expected: expected_gen.0,
                        actual: generation.0,
                    });
                }
                *slot = Some(progress);
                Ok(())
            }
            _ => Err(RepairError::InvalidTransition {
                session_id: session_id.as_str().to_owned(),
                detail: "explain is not running".into(),
            }),
        }
    }

    /// Completes an explain run with a diagnosis, rejecting stale generations so old tasks
    /// can NEVER overwrite newer deliberations.
    pub fn complete_explain(
        &mut self,
        session_id: &CanonicalProblemId,
        expected_gen: RunGeneration,
        headline: String,
        summary: String,
        murderboard_blocked: bool,
        objections: Vec<MurderboardObjection>,
    ) -> Result<()> {
        let now_ms = self.clock.now_ms();
        let rec = self
            .sessions
            .get_mut(session_id.as_str())
            .ok_or_else(|| RepairError::SessionNotFound(session_id.as_str().to_owned()))?;
        let active_gen = match &rec.explain {
            ExplainState::Running { generation, .. } => *generation,
            ExplainState::Diagnosed { generation, .. }
            | ExplainState::Failed { generation, .. } => {
                return Err(RepairError::StaleGeneration {
                    expected: expected_gen.0,
                    actual: generation.0,
                });
            }
            ExplainState::Idle => {
                return Err(RepairError::InvalidTransition {
                    session_id: session_id.as_str().to_owned(),
                    detail: "cannot complete idle explain".into(),
                });
            }
        };
        if active_gen != expected_gen {
            return Err(RepairError::StaleGeneration {
                expected: expected_gen.0,
                actual: active_gen.0,
            });
        }
        rec.explain_cancel = None;
        rec.explain = ExplainState::Diagnosed {
            generation: expected_gen,
            headline,
            summary,
            murderboard_blocked,
            objections,
            completed_at_ms: now_ms,
        };
        Ok(())
    }

    /// Marks an explain run failed, rejecting stale generations.
    pub fn fail_explain(
        &mut self,
        session_id: &CanonicalProblemId,
        expected_gen: RunGeneration,
        error: String,
    ) -> Result<()> {
        let now_ms = self.clock.now_ms();
        let rec = self
            .sessions
            .get_mut(session_id.as_str())
            .ok_or_else(|| RepairError::SessionNotFound(session_id.as_str().to_owned()))?;
        if let ExplainState::Running { generation, .. } = &rec.explain {
            if *generation != expected_gen {
                return Err(RepairError::StaleGeneration {
                    expected: expected_gen.0,
                    actual: generation.0,
                });
            }
            rec.explain_cancel = None;
            rec.explain = ExplainState::Failed {
                generation: expected_gen,
                error,
                failed_at_ms: now_ms,
            };
            return Ok(());
        }
        Err(RepairError::InvalidTransition {
            session_id: session_id.as_str().to_owned(),
            detail: "explain is not running".into(),
        })
    }

    /// Prepares a new generation-fenced repair staging workspace (isolated git worktree or
    /// filtered staging copy when `policy.isolated_worktree == true`, or streaming disk-backed
    /// in-place workspace when `false`).
    ///
    /// Safety invariants:
    /// - Rejects isolated git worktree staging fail-closed when live tracked files are dirty
    ///   (prevents silently clobbering uncommitted edits on promote).
    /// - Disallows concurrent in-place staging sessions on the same workspace.
    /// - Auto-reverts any superseded in-place staging lease on the same session before re-snapshotting.
    pub fn prepare_staging(
        &mut self,
        session_id: &CanonicalProblemId,
    ) -> Result<(StagingLease, watch::Receiver<bool>)> {
        // Check admission before allocating an expensive staging copy.
        self.ensure_session(session_id)?;
        let ws_root = self.policy.workspace_root.clone();

        if !self.policy.isolated_worktree {
            // Prevent two sessions from mutating the same live workspace in-place concurrently.
            let other_active = self.sessions.iter().find_map(|(k, rec)| {
                (k != session_id.as_str()
                    && rec
                        .staging
                        .as_ref()
                        .is_some_and(|s| s.isolation_guard.is_none()))
                .then(|| k.clone())
            });
            if let Some(other_id) = other_active {
                return Err(RepairError::PolicyViolation(format!(
                    "concurrent in-place repair blocked: session `{other_id}` already holds live workspace staging"
                )));
            }
            // If this same session had a prior unpromoted in-place staging lease, revert it BEFORE
            // capturing the new `before_snapshot` so prior half-edits don't become the new baseline!
            if let Some(prev) = self
                .sessions
                .get_mut(session_id.as_str())
                .and_then(|rec| rec.staging.take())
            {
                let _ = prev.cancel_tx.send(true);
                if prev.isolation_guard.is_none()
                    && let Some(ref bk_id) = prev.in_place_backup_id
                {
                    let _ = revert_in_place_with_created(
                        &self.journal,
                        &ws_root,
                        bk_id,
                        &prev.before_snapshot,
                    );
                }
            }
        } else if ws_root.join(".git").exists() {
            // Fail closed when live git workspace has uncommitted tracked changes!
            ensure_git_tracked_tree_clean(&ws_root)?;
        }

        let generation = self.alloc_gen();
        let now_ms = self.clock.now_ms();

        let baseline = if self.policy.isolated_worktree {
            let live = snapshot_merkle_tree(&ws_root)?;
            let identity = LiveInputs::capture(&ws_root, &live)?;
            Some((identity, live))
        } else {
            None
        };
        let (patch_root, isolation_guard, isolated_worktree) = if self.policy.isolated_worktree {
            let guard = if ws_root.join(".git").exists() {
                // A raw copy would silently expose ignored and untracked files to
                // the patch writer if Git could not create a clean checkout.
                IsolationGuard::Worktree(WorktreeGuard::create(&ws_root, self.clock.as_ref())?)
            } else {
                IsolationGuard::StagingCopy(StagingDirGuard::copy_workspace(&ws_root)?)
            };
            let p = guard.path().to_path_buf();
            (p, Some(guard), true)
        } else {
            (ws_root.clone(), None, false)
        };

        let before_snapshot = snapshot_merkle_tree(&patch_root)?;
        let live_inputs = if let Some((identity, live)) = baseline {
            // A worktree excludes untracked files. Bind them to the live
            // fingerprint without exposing them to the staging provider.
            if before_snapshot
                .entries
                .iter()
                .any(|(path, entry)| live.entries.get(path) != Some(entry))
            {
                return Err(RepairError::ToctouViolation(
                    "isolated inputs differ from the original workspace".into(),
                ));
            }
            if self.policy.verify_cmd.is_some() || self.policy.build_cmd.is_some() {
                identity.check_isolation(&live, &before_snapshot)?;
            }
            Some(Arc::new(identity))
        } else {
            None
        };

        // When operating in-place (`!isolated_worktree`), stream-backup every existing file in
        // `before_snapshot` to disk BEFORE mutation so reject NEVER loses or deletes `> 2 MiB` files!
        let in_place_backup_id = if !isolated_worktree {
            let existing_rels: Vec<String> = before_snapshot
                .entries
                .keys()
                .map(|p| crate::policy::normalize_rel_path(p))
                .collect();
            let manifest = self.journal.create_streaming_backup(
                session_id.as_str(),
                generation.0,
                &ws_root,
                &existing_rels,
                &before_snapshot.root_hash,
            )?;
            Some(manifest.backup_id)
        } else {
            None
        };

        let (cancel_tx, cancel_rx) = watch::channel(false);
        let rec = self.ensure_session(session_id)?;
        if let Some(prev) = rec.staging.take() {
            let _ = prev.cancel_tx.send(true);
        }
        rec.recovered_undo = None;
        rec.repair = RepairState::Staging {
            generation,
            started_at_ms: now_ms,
        };
        rec.staging = Some(ActiveStaging {
            generation,
            patch_root: patch_root.clone(),
            isolation_guard,
            before_snapshot,
            live_inputs,
            in_place_backup_id,
            touched: Vec::new(),
            patch_sha256: None,
            live_before_digests: BTreeMap::new(),
            worktree_verify_passed: None,
            cancel_tx,
            snapshot: None,
            approved_verification: false,
        });

        Ok((
            StagingLease {
                session_id: session_id.clone(),
                generation,
                patch_root,
                isolated_worktree,
            },
            cancel_rx,
        ))
    }

    /// Executes a configured `verify_cmd` or `build_cmd` inside `target_dir` under OS confinement
    /// (`wingwalk_sandbox::confined_build_command`). Returns `Ok(true)` iff exit status is `0`.
    pub fn run_confined_command(&self, target_dir: &Path, argv: &[String]) -> Result<bool> {
        // Legacy synchronous callers may already be inside a Tokio runtime. Keep the
        // supervised subprocess on its own thread and never collect unbounded output.
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let (_tx, rx) = watch::channel(false);
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()?
                        .block_on(run_check(target_dir, argv, rx))
                })
                .join()
                .map_err(|_| RepairError::Canceled)?
        })
    }

    /// Call only after approval has been authenticated. A configured command must
    /// succeed for this exact generation even if automatic testing was enabled.
    pub fn prepare_verification(
        &self,
        session_id: &CanonicalProblemId,
        expected_gen: RunGeneration,
        approved_patch_sha256: &str,
    ) -> Result<Option<VerificationJob>> {
        let rec = self
            .sessions
            .get(session_id.as_str())
            .ok_or_else(|| RepairError::SessionNotFound(session_id.to_string()))?;
        let RepairState::AwaitingApproval {
            generation,
            approval_vm,
            ..
        } = &rec.repair
        else {
            return Err(RepairError::InvalidTransition {
                session_id: session_id.to_string(),
                detail: "repair is not awaiting approval".into(),
            });
        };
        if *generation != expected_gen {
            return Err(RepairError::StaleGeneration {
                expected: expected_gen.0,
                actual: generation.0,
            });
        }
        if approval_vm.murderboard_blocked || approval_vm.patch_sha256 != approved_patch_sha256 {
            return Err(RepairError::PolicyViolation(
                "blocked review or incorrect approved digest".into(),
            ));
        }
        let commands: Vec<_> = self
            .policy
            .verify_cmd
            .iter()
            .chain(&self.policy.build_cmd)
            .cloned()
            .collect();
        if commands.is_empty() {
            return Ok(None);
        }
        let lease = rec.staging.as_ref().ok_or(RepairError::Canceled)?;
        if lease.isolation_guard.is_none() {
            return Err(RepairError::PolicyViolation(
                "verification requires isolated staging".into(),
            ));
        }
        if self.policy.require_signed_head {
            self.verify_signed_head(None)?;
        }
        Ok(Some(VerificationJob {
            session_id: session_id.clone(),
            generation: *generation,
            patch_root: lease.patch_root.clone(),
            patch_sha256: approved_patch_sha256.to_owned(),
            snapshot: lease.snapshot.clone().ok_or(RepairError::Canceled)?,
            live_inputs: lease.live_inputs.clone().ok_or(RepairError::Canceled)?,
            commands,
            cancel: lease.cancel_tx.subscribe(),
        }))
    }

    /// Record only the result of a matching, still-current verification job.
    pub fn record_verification(&mut self, result: VerificationResult) -> Result<()> {
        let VerificationResult { job, passed } = result;
        let rec = self
            .sessions
            .get_mut(job.session_id.as_str())
            .ok_or(RepairError::Canceled)?;
        let lease = rec.staging.as_mut().ok_or(RepairError::Canceled)?;
        if lease.generation != job.generation
            || lease.patch_root != job.patch_root
            || lease.patch_sha256.as_ref() != Some(&job.patch_sha256)
            || lease.snapshot.as_ref() != Some(&job.snapshot)
            || *job.cancel.borrow()
        {
            return Err(RepairError::Canceled);
        }
        let RepairState::AwaitingApproval {
            approval_vm,
            staged,
            ..
        } = &mut rec.repair
        else {
            return Err(RepairError::Canceled);
        };
        lease.approved_verification = passed;
        lease.worktree_verify_passed = Some(passed);
        staged.worktree_verify_passed = Some(passed);
        approval_vm.worktree_verify_passed = Some(passed);
        if !passed {
            return Err(RepairError::PolicyViolation(
                "configured verification failed; live files unchanged".into(),
            ));
        }
        Ok(())
    }

    /// Explicitly runs configured `policy.verify_cmd` and/or `policy.build_cmd` inside the active
    /// staging workspace using OS confinement (`confined_build_command`), recording the truthful
    /// result into `worktree_verify_passed`.
    pub fn verify_staged(
        &mut self,
        session_id: &CanonicalProblemId,
        expected_gen: RunGeneration,
    ) -> Result<bool> {
        let (patch_root, live_inputs) = {
            let rec = self
                .sessions
                .get(session_id.as_str())
                .ok_or_else(|| RepairError::SessionNotFound(session_id.as_str().to_owned()))?;
            let active = rec
                .staging
                .as_ref()
                .ok_or_else(|| RepairError::InvalidTransition {
                    session_id: session_id.as_str().to_owned(),
                    detail: "no active staging lease to verify".into(),
                })?;
            if active.generation != expected_gen {
                return Err(RepairError::StaleGeneration {
                    expected: expected_gen.0,
                    actual: active.generation.0,
                });
            }
            (active.patch_root.clone(), active.live_inputs.clone())
        };

        let commands: Vec<_> = self
            .policy
            .verify_cmd
            .iter()
            .chain(&self.policy.build_cmd)
            .cloned()
            .collect();
        if commands.is_empty() {
            return Err(RepairError::PolicyViolation(
                "no verify_cmd or build_cmd configured in RepairPolicy".into(),
            ));
        }
        let expected = snapshot_identity(&patch_root)?;
        let all_ok = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let (_tx, rx) = watch::channel(false);
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()?
                        .block_on(verify_copy(
                            &patch_root,
                            &expected,
                            live_inputs.as_deref(),
                            &commands,
                            rx,
                        ))
                })
                .join()
                .map_err(|_| RepairError::Canceled)?
        })?;

        if let Some(rec) = self.sessions.get_mut(session_id.as_str()) {
            if let Some(ref mut active) = rec.staging
                && active.generation == expected_gen
            {
                active.worktree_verify_passed = Some(all_ok);
            }
            if let RepairState::AwaitingApproval {
                generation,
                staged,
                approval_vm,
            } = &mut rec.repair
                && *generation == expected_gen
            {
                staged.worktree_verify_passed = Some(all_ok);
                approval_vm.worktree_verify_passed = Some(all_ok);
            }
        }
        Ok(all_ok)
    }

    /// Inspects edits performed inside the staged workspace via SHA-256 Merkle diff, verifies
    /// zero `.git` control tampering, enforces extension & sensitive-file policy, generates a
    /// real Myers unified diff bundle + risk-tier `ApprovalViewModel`, writes a WAL entry, and
    /// transitions the session to [`RepairState::AwaitingApproval`].
    pub fn finalize_staging(
        &mut self,
        session_id: &CanonicalProblemId,
        expected_gen: RunGeneration,
        input: FinalizeStagingInput,
    ) -> Result<(ApprovalViewModel, PatchDiffBundle)> {
        let ws_root = self.policy.workspace_root.clone();
        let allowed_exts = self.policy.allowed_extensions.clone();
        let auto_verify = self.policy.auto_test_in_worktree
            && (self.policy.verify_cmd.is_some() || self.policy.build_cmd.is_some());

        {
            let rec = self
                .sessions
                .get(session_id.as_str())
                .ok_or_else(|| RepairError::SessionNotFound(session_id.as_str().to_owned()))?;
            match &rec.repair {
                RepairState::Staging { generation, .. } if *generation == expected_gen => {}
                RepairState::Staging { generation, .. } => {
                    return Err(RepairError::StaleGeneration {
                        expected: expected_gen.0,
                        actual: generation.0,
                    });
                }
                _ => {
                    return Err(RepairError::InvalidTransition {
                        session_id: session_id.as_str().to_owned(),
                        detail: "repair is not in staging state".into(),
                    });
                }
            }
        }

        if auto_verify {
            self.verify_staged(session_id, expected_gen)?;
        }

        let rec = self
            .sessions
            .get_mut(session_id.as_str())
            .ok_or_else(|| RepairError::SessionNotFound(session_id.as_str().to_owned()))?;
        let active = rec
            .staging
            .as_mut()
            .ok_or_else(|| RepairError::InvalidTransition {
                session_id: session_id.as_str().to_owned(),
                detail: "no active staging lease".into(),
            })?;
        if active.generation != expected_gen {
            return Err(RepairError::StaleGeneration {
                expected: expected_gen.0,
                actual: active.generation.0,
            });
        }
        // Caller-supplied assertions cannot attest that a command actually ran.
        let effective_verify_passed = active.worktree_verify_passed;

        let after_snapshot = snapshot_merkle_tree(&active.patch_root)?;
        let snap_diff = diff_merkle_snapshots(&active.before_snapshot, &after_snapshot);
        if !snap_diff.git_tampered.is_empty() {
            let msg = format!(
                "blocked VCS control tampering: {}",
                snap_diff.git_tampered.join(", ")
            );
            rec.repair = RepairState::Failed {
                generation: expected_gen,
                error: msg.clone(),
            };
            let _ = self.journal.append_wal(
                session_id.as_str(),
                expected_gen.0,
                WalEventKind::Failed { error: msg.clone() },
            );
            return Err(RepairError::PolicyViolation(msg));
        }

        let touched = snap_diff.all_touched();
        if touched.is_empty() {
            return Err(RepairError::PolicyViolation("empty repair proposal".into()));
        }
        if let Err(e) = enforce_extension_policy(&active.patch_root, &touched, &allowed_exts) {
            rec.repair = RepairState::Failed {
                generation: expected_gen,
                error: e.to_string(),
            };
            let _ = self.journal.append_wal(
                session_id.as_str(),
                expected_gen.0,
                WalEventKind::Failed {
                    error: e.to_string(),
                },
            );
            return Err(e);
        }

        let patch_sha256 = compute_staged_patch_digest(&active.patch_root, &touched)?;

        // Read bounded before/after texts for Myers unified diff generation (large/binary files
        // emit a compact hash summary to bound RAM), AND snapshot live-workspace digests for
        // TOCTOU verification in `approve_and_promote`!
        let mut owned_pairs: Vec<(String, Option<String>, Option<String>)> =
            Vec::with_capacity(touched.len());
        let mut any_binary_or_oversized = false;
        let mut live_before_digests: BTreeMap<String, Option<String>> = BTreeMap::new();
        let in_place_manifest = if let Some(ref bk_id) = active.in_place_backup_id {
            Some(self.journal.load_backup(bk_id)?)
        } else {
            None
        };

        for rel_str in &touched {
            let rel = Path::new(rel_str);
            let live_path = ws_root.join(rel);
            if path_has_symlink_component(&ws_root, rel) {
                return Err(RepairError::PolicyViolation(format!(
                    "blocked symlink in live target: {rel_str}"
                )));
            }
            let live_digest = hash_optional_regular_file(&live_path)?;
            if active.isolation_guard.is_some()
                && active
                    .before_snapshot
                    .entries
                    .get(rel)
                    .map(|entry| &entry.sha256_hex)
                    != live_digest.as_ref()
            {
                return Err(RepairError::ToctouViolation(format!(
                    "live target changed during staging: {rel_str}"
                )));
            }
            live_before_digests.insert(rel_str.clone(), live_digest);

            let (old_text, old_capped) = if active.isolation_guard.is_some() {
                read_text_for_diff(&live_path)
            } else if let Some(ref manifest) = in_place_manifest {
                manifest
                    .files
                    .iter()
                    .find(|f| f.rel_path == *rel_str)
                    .and_then(|f| f.backup_blob.as_ref())
                    .map_or((None, false), |blob_rel| {
                        let blob_path = self
                            .journal
                            .backups_dir()
                            .join(&manifest.backup_id)
                            .join(blob_rel);
                        read_text_for_diff(&blob_path)
                    })
            } else {
                (None, false)
            };
            let (new_text, new_capped) = read_text_for_diff(&active.patch_root.join(rel));
            any_binary_or_oversized |= old_capped || new_capped;
            owned_pairs.push((rel_str.clone(), old_text, new_text));
        }

        let diff_inputs: Vec<FileDiffInput<'_>> = owned_pairs
            .iter()
            .map(|(path, old_t, new_t)| FileDiffInput {
                path: path.as_str(),
                old_text: old_t.as_deref(),
                new_text: new_t.as_deref(),
            })
            .collect();

        let isolated = active.isolation_guard.is_some();
        let diff_ctx = DiffClassificationContext {
            gate_kind: input.gate_kind,
            murderboard_blocked: input.murderboard_blocked,
            will_execute_commands: !input.commands_to_run.is_empty(),
            worktree_verify_passed: effective_verify_passed,
            isolated_worktree: isolated,
            incomplete_inputs: any_binary_or_oversized,
            ..Default::default()
        };
        let bundle = compute_patch_bundle(&diff_inputs, &diff_ctx);

        let mut approval_vm = ApprovalViewModel::new(
            session_id.clone(),
            input.gate_kind,
            bundle.risk_tier,
            input.auth_tier,
            patch_sha256.clone(),
            input.headline,
            input.summary,
            ws_root.display().to_string(),
        );
        approval_vm.files = bundle.files.clone();
        approval_vm.risk_flags = bundle.risk_flags.clone();
        approval_vm.murderboard_blocked = input.murderboard_blocked;
        approval_vm.murderboard_objections = input.murderboard_objections;
        approval_vm.questions_for_user = input.questions_for_user;
        approval_vm.commands_to_run = input.commands_to_run;
        approval_vm.diff_text =
            (!bundle.preview_diff.is_empty()).then(|| bundle.preview_diff.clone());
        approval_vm.diff_truncated = bundle.diff_truncated;
        approval_vm.worktree_verify_passed = effective_verify_passed;
        approval_vm.isolated_worktree = isolated;

        active.snapshot = Some((after_snapshot.root_hash, after_snapshot.git_control_hash));
        active.touched = touched.clone();
        active.patch_sha256 = Some(patch_sha256.clone());
        active.live_before_digests = live_before_digests;
        active.worktree_verify_passed = effective_verify_passed;

        let staged_summary = StagedPatchSummary {
            patch_sha256: patch_sha256.clone(),
            touched_files: touched,
            preview_diff: bundle.preview_diff.clone(),
            diff_truncated: bundle.diff_truncated,
            risk_tier: bundle.risk_tier,
            isolated_worktree: isolated,
            worktree_verify_passed: effective_verify_passed,
        };

        rec.repair = RepairState::AwaitingApproval {
            generation: expected_gen,
            staged: staged_summary,
            approval_vm: Box::new(approval_vm.clone()),
        };

        self.journal.append_wal(
            session_id.as_str(),
            expected_gen.0,
            WalEventKind::Staged {
                patch_sha256,
                files_count: approval_vm.files.len(),
            },
        )?;

        Ok((approval_vm, bundle))
    }

    /// Approves and atomically promotes a staged patch after Murderboard gate check, optional
    /// signed-HEAD verification, staged AND live-workspace TOCTOU SHA-256 verification, and
    /// durable streaming disk backup creation. Auto-rolls back on any mid-promote failure!
    pub fn approve_and_promote(
        &mut self,
        session_id: &CanonicalProblemId,
        expected_gen: RunGeneration,
        approved_patch_sha256: &str,
    ) -> Result<BackupManifest> {
        self.approve_and_promote_with_checkpoint(
            session_id,
            expected_gen,
            approved_patch_sha256,
            |_| Ok(()),
        )
    }

    /// Checkpoint an isolated promotion's durable backup before its first live write.
    /// The callback runs under the transaction lock and must not reenter repair.
    pub fn approve_and_promote_with_checkpoint(
        &mut self,
        session_id: &CanonicalProblemId,
        expected_gen: RunGeneration,
        approved_patch_sha256: &str,
        before_apply: impl FnOnce(&BackupManifest) -> Result<()>,
    ) -> Result<BackupManifest> {
        let ws_root = self.policy.workspace_root.clone();
        let require_signed_head = self.policy.require_signed_head;
        let _transaction = transaction_lock(self.journal.root_dir())?;

        // Pre-flight checks BEFORE `.take()`ing `rec.staging` or mutating any file!
        let (active_gen, murderboard_blocked) = {
            let rec = self
                .sessions
                .get(session_id.as_str())
                .ok_or_else(|| RepairError::SessionNotFound(session_id.as_str().to_owned()))?;
            match &rec.repair {
                RepairState::AwaitingApproval {
                    generation,
                    approval_vm,
                    ..
                } => (*generation, approval_vm.murderboard_blocked),
                _ => {
                    return Err(RepairError::InvalidTransition {
                        session_id: session_id.as_str().to_owned(),
                        detail: "repair is not awaiting approval".into(),
                    });
                }
            }
        };
        if active_gen != expected_gen {
            return Err(RepairError::StaleGeneration {
                expected: expected_gen.0,
                actual: active_gen.0,
            });
        }
        if murderboard_blocked {
            return Err(RepairError::PolicyViolation(
                "cannot promote patch while Murderboard review is blocked".into(),
            ));
        }
        if require_signed_head {
            let _proof = self.verify_signed_head(None)?;
        }

        // Validate staged digest, on-disk staged TOCTOU, non-symlink containment, AND live-workspace
        // TOCTOU while `rec.staging` is still borrowed immutably!
        let preflight_err: Option<RepairError> = {
            let rec = self
                .sessions
                .get(session_id.as_str())
                .ok_or_else(|| RepairError::SessionNotFound(session_id.as_str().to_owned()))?;
            let staged = rec
                .staging
                .as_ref()
                .ok_or_else(|| RepairError::InvalidTransition {
                    session_id: session_id.as_str().to_owned(),
                    detail: "missing staged payload".into(),
                })?;
            let Some(ref expected_digest) = staged.patch_sha256 else {
                return Err(RepairError::InvalidTransition {
                    session_id: session_id.as_str().to_owned(),
                    detail: "staging was never finalized".into(),
                });
            };
            if (self.policy.verify_cmd.is_some() || self.policy.build_cmd.is_some())
                && !staged.approved_verification
            {
                return Err(RepairError::PolicyViolation(
                    "approved verification is required before promotion".into(),
                ));
            }
            if staged.snapshot.as_ref() != Some(&snapshot_identity(&staged.patch_root)?) {
                Some(RepairError::ToctouViolation(
                    "staged tree changed after review".into(),
                ))
            } else if !ct_eq(approved_patch_sha256.as_bytes(), expected_digest.as_bytes()) {
                Some(RepairError::ToctouViolation(
                    "approved patch digest mismatch".into(),
                ))
            } else {
                match compute_staged_patch_digest(&staged.patch_root, &staged.touched) {
                    Ok(live_staged_digest)
                        if !ct_eq(live_staged_digest.as_bytes(), expected_digest.as_bytes()) =>
                    {
                        Some(RepairError::ToctouViolation(
                            "staged patch files changed on disk after approval".into(),
                        ))
                    }
                    Err(e) => Some(e),
                    Ok(_) => {
                        if staged.isolation_guard.is_some() {
                            validate_promote_targets_and_live_toctou(
                                &ws_root,
                                &staged.patch_root,
                                &staged.touched,
                                &staged.live_before_digests,
                            )
                            .and_then(|()| {
                                staged
                                    .live_inputs
                                    .as_ref()
                                    .ok_or(RepairError::Canceled)?
                                    .validate(&ws_root, None)
                            })
                            .err()
                        } else {
                            None
                        }
                    }
                }
            }
        };

        if let Some(err) = preflight_err {
            let msg = err.to_string();
            let rec = self
                .sessions
                .get_mut(session_id.as_str())
                .ok_or_else(|| RepairError::SessionNotFound(session_id.as_str().to_owned()))?;
            if let Some(staged) = rec.staging.take() {
                // In-place mode: auto-revert live workspace edits on TOCTOU/preflight failure!
                if staged.isolation_guard.is_none()
                    && let Some(ref bk_id) = staged.in_place_backup_id
                {
                    let _ = revert_in_place_with_created(
                        &self.journal,
                        &ws_root,
                        bk_id,
                        &staged.before_snapshot,
                    );
                }
            }
            rec.repair = RepairState::Failed {
                generation: expected_gen,
                error: msg.clone(),
            };
            let _ = self.journal.append_wal(
                session_id.as_str(),
                expected_gen.0,
                WalEventKind::Failed { error: msg },
            );
            return Err(err);
        }

        // All pre-flight checks succeeded — take ownership of `staged` and perform guarded promote.
        let staged = self
            .sessions
            .get_mut(session_id.as_str())
            .and_then(|rec| rec.staging.take())
            .ok_or_else(|| RepairError::InvalidTransition {
                session_id: session_id.as_str().to_owned(),
                detail: "missing staged payload".into(),
            })?;
        let expected_digest =
            staged
                .patch_sha256
                .clone()
                .ok_or_else(|| RepairError::InvalidTransition {
                    session_id: session_id.as_str().to_owned(),
                    detail: "staging was never finalized".into(),
                })?;
        let verified_flag = staged.worktree_verify_passed.unwrap_or(false);

        let finalized_manifest = if staged.isolation_guard.is_some() {
            let result = self
                .journal
                .create_streaming_backup(
                    session_id.as_str(),
                    expected_gen.0,
                    &ws_root,
                    &staged.touched,
                    &expected_digest,
                )
                .and_then(|manifest| {
                    before_apply(&manifest)?;
                    // Backups and the durable job checkpoint can take time.
                    // Recheck as close to the writes as possible under the lock.
                    let live = staged.live_inputs.as_ref().ok_or(RepairError::Canceled)?;
                    live.validate(&ws_root, None)?;
                    self.journal.apply_staged(
                        manifest,
                        &staged.patch_root,
                        &staged.live_before_digests,
                        verified_flag,
                        || {
                            live.validate(
                                &ws_root,
                                Some((&staged.before_snapshot, &staged.touched)),
                            )
                        },
                    )
                });
            match result {
                Ok(manifest) => manifest,
                Err(error) => {
                    let msg = error.to_string();
                    if let Some(rec) = self.sessions.get_mut(session_id.as_str()) {
                        rec.repair = RepairState::Failed {
                            generation: expected_gen,
                            error: msg.clone(),
                        };
                    }
                    let _ = self.journal.append_wal(
                        session_id.as_str(),
                        expected_gen.0,
                        WalEventKind::Failed { error: msg },
                    );
                    return Err(error);
                }
            }
        } else {
            let Some(bk_id) = staged.in_place_backup_id.clone() else {
                return Err(RepairError::ToctouViolation(
                    "missing pre-mutation in-place backup".into(),
                ));
            };
            // Update manifest `patch_sha256` to actual approved digest AND register created files.
            let mut manifest = self.journal.load_backup(&bk_id)?;
            manifest.patch_sha256 = expected_digest.clone();
            for rel_str in &staged.touched {
                if !manifest.files.iter().any(|f| f.rel_path == *rel_str) {
                    manifest.files.push(crate::journal::BackupFileEntry {
                        rel_path: rel_str.clone(),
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
            }
            let backup_dir = self.journal.backups_dir().join(&bk_id);
            let body = serde_json::to_vec_pretty(&manifest)?;
            let tmp = backup_dir.join(format!(".manifest-upd-{}.json", random_hex(6)));
            write_private_file(&tmp, &body)?;
            if let Err(e) = fs::rename(&tmp, backup_dir.join("manifest.json")) {
                let _ = fs::remove_file(&tmp);
                return Err(RepairError::Io(e));
            }
            let manifest = self.journal.record_applied_state(&bk_id)?;
            self.journal.append_wal(
                session_id.as_str(),
                expected_gen.0,
                WalEventKind::Promoted {
                    backup_id: bk_id,
                    patch_sha256: manifest.patch_sha256.clone(),
                },
            )?;
            manifest
        };

        let backup_id = &finalized_manifest.backup_id;
        let can_revert = !finalized_manifest.files.is_empty();

        if let Some(rec) = self.sessions.get_mut(session_id.as_str()) {
            rec.repair = RepairState::Applied {
                generation: expected_gen,
                backup_id: backup_id.clone(),
                patch_sha256: expected_digest.clone(),
                files_modified: staged.touched.clone(),
                // Truthful: ONLY true when worktree/staged verification actually passed!
                verified: verified_flag,
                can_revert,
            };
        }

        // Dropping `staged` cleans up the isolated worktree / staging dir cleanly.
        drop(staged);

        Ok(finalized_manifest)
    }

    /// Rejects a staged patch safely:
    /// - Isolated worktree: drops the throwaway worktree without touching live workspace.
    /// - In-place: restores ALL pre-existing files (including `> 2 MiB` files!) from their
    ///   streaming disk blobs and deletes ONLY newly created files.
    pub fn reject_repair(
        &mut self,
        session_id: &CanonicalProblemId,
        expected_gen: RunGeneration,
        reason: impl Into<String>,
    ) -> Result<()> {
        let reason = reason.into();
        let rec = self
            .sessions
            .get_mut(session_id.as_str())
            .ok_or_else(|| RepairError::SessionNotFound(session_id.as_str().to_owned()))?;
        let Some(staged) = rec.staging.take() else {
            return Err(RepairError::InvalidTransition {
                session_id: session_id.as_str().to_owned(),
                detail: "no staged repair to reject".into(),
            });
        };
        if staged.generation != expected_gen {
            rec.staging = Some(staged);
            return Err(RepairError::StaleGeneration {
                expected: expected_gen.0,
                actual: rec.staging.as_ref().map_or(0, |s| s.generation.0),
            });
        }

        let _ = staged.cancel_tx.send(true);

        if staged.isolation_guard.is_none()
            && let Some(ref bk_id) = staged.in_place_backup_id
        {
            revert_in_place_with_created(
                &self.journal,
                &self.policy.workspace_root,
                bk_id,
                &staged.before_snapshot,
            )?;
        }

        drop(staged);
        rec.repair = RepairState::Rejected {
            generation: expected_gen,
            reason: reason.clone(),
        };
        self.journal.append_wal(
            session_id.as_str(),
            expected_gen.0,
            WalEventKind::Rejected { reason },
        )?;
        Ok(())
    }

    /// Reverts a promoted repair with 3-way edit conflict checking (survives actor restart/relaunch
    /// when `explicit_backup_id` is supplied or loaded from [`JournalStore::list_backups`]).
    pub fn undo_repair(
        &mut self,
        session_id: &CanonicalProblemId,
        explicit_backup_id: Option<&str>,
        force: bool,
    ) -> Result<UndoOutcome> {
        let backup_id = if let Some(id) = explicit_backup_id {
            // Bind explicit backup ID strictly to this actor's canonical workspace AND session_id!
            let manifest = self.journal.load_backup(id)?;
            let canon_ws = fs::canonicalize(&self.policy.workspace_root)?;
            let canon_manifest_ws = fs::canonicalize(&manifest.workspace_root)
                .unwrap_or_else(|_| manifest.workspace_root.clone());
            if canon_manifest_ws != canon_ws {
                return Err(RepairError::PolicyViolation(format!(
                    "backup `{id}` belongs to a different workspace"
                )));
            }
            if manifest.session_id != session_id.as_str() {
                return Err(RepairError::PolicyViolation(format!(
                    "backup `{id}` belongs to session `{}`, not `{}`",
                    manifest.session_id,
                    session_id.as_str()
                )));
            }
            id.to_owned()
        } else if let Some(rec) = self.sessions.get(session_id.as_str()) {
            match &rec.repair {
                RepairState::Applied { backup_id, .. } => backup_id.clone(),
                _ => {
                    return Err(RepairError::InvalidTransition {
                        session_id: session_id.as_str().to_owned(),
                        detail: "no applied repair backup in session".into(),
                    });
                }
            }
        } else {
            return Err(RepairError::SessionNotFound(session_id.as_str().to_owned()));
        };

        let outcome = self.journal.undo_backup(&backup_id, force)?;
        if matches!(outcome, UndoOutcome::Restored { .. }) {
            let fallback_gen = self.alloc_gen();
            if let Some(rec) = self.sessions.get_mut(session_id.as_str()) {
                let rev_gen = match &rec.repair {
                    RepairState::Applied { generation, .. } => *generation,
                    _ => fallback_gen,
                };
                rec.recovered_undo = None;
                rec.repair = RepairState::Reverted {
                    generation: rev_gen,
                    backup_id,
                };
            }
        }
        Ok(outcome)
    }

    /// Durable history is scoped to the actual project, independently of
    /// the bounded map of active threads. Legacy entries require WAL evidence.
    pub fn undo_history(&self) -> Result<Vec<BackupManifest>> {
        let _transaction = transaction_lock(self.journal.root_dir())?;
        let (_, mut backups) = self
            .journal
            .workspace_backups(&self.policy.workspace_root, false)?;
        backups.retain(|entry| !entry.files.is_empty());
        Ok(backups)
    }

    pub fn restore_retained(&mut self, expected: &BackupManifest) -> Result<UndoOutcome> {
        let outcome = self
            .journal
            .restore_retained(&self.policy.workspace_root, expected)?;
        if matches!(outcome, UndoOutcome::Restored { .. })
            && let Some(rec) = self.sessions.get_mut(&expected.session_id)
            && matches!(&rec.repair, RepairState::Applied {backup_id,..} if *backup_id==expected.backup_id)
        {
            rec.recovered_undo = None;
            rec.repair = RepairState::Reverted {
                generation: RunGeneration(expected.generation),
                backup_id: expected.backup_id.clone(),
            };
        }
        Ok(outcome)
    }

    /// Verifies signed git `HEAD` before Gate-2 deploy via `wingwalk-auth`.
    pub fn verify_signed_head(&self, expected_tree_oid: Option<&str>) -> Result<SignedHeadProof> {
        Ok(verify_git_signed_head(
            &self.policy.workspace_root,
            self.policy.allowed_signers_path.as_deref(),
            expected_tree_oid,
        )?)
    }
}

enum ActorCmd {
    StartExplain {
        session_id: CanonicalProblemId,
        reply: oneshot::Sender<Result<(RunGeneration, watch::Receiver<bool>)>>,
    },
    UpdateExplainProgress {
        session_id: CanonicalProblemId,
        expected_gen: RunGeneration,
        progress: CouncilProgress,
        reply: oneshot::Sender<Result<()>>,
    },
    CompleteExplain {
        session_id: CanonicalProblemId,
        expected_gen: RunGeneration,
        headline: String,
        summary: String,
        murderboard_blocked: bool,
        objections: Vec<MurderboardObjection>,
        reply: oneshot::Sender<Result<()>>,
    },
    FailExplain {
        session_id: CanonicalProblemId,
        expected_gen: RunGeneration,
        error: String,
        reply: oneshot::Sender<Result<()>>,
    },
    PrepareStaging {
        session_id: CanonicalProblemId,
        reply: oneshot::Sender<Result<(StagingLease, watch::Receiver<bool>)>>,
    },
    VerifyStaged {
        session_id: CanonicalProblemId,
        expected_gen: RunGeneration,
        reply: oneshot::Sender<Result<bool>>,
    },
    FinalizeStaging {
        session_id: CanonicalProblemId,
        expected_gen: RunGeneration,
        input: FinalizeStagingInput,
        reply: oneshot::Sender<Result<(ApprovalViewModel, PatchDiffBundle)>>,
    },
    ApproveAndPromote {
        session_id: CanonicalProblemId,
        expected_gen: RunGeneration,
        approved_patch_sha256: String,
        reply: oneshot::Sender<Result<BackupManifest>>,
    },
    RejectRepair {
        session_id: CanonicalProblemId,
        expected_gen: RunGeneration,
        reason: String,
        reply: oneshot::Sender<Result<()>>,
    },
    UndoRepair {
        session_id: CanonicalProblemId,
        explicit_backup_id: Option<String>,
        force: bool,
        reply: oneshot::Sender<Result<UndoOutcome>>,
    },
    GetSession {
        session_id: CanonicalProblemId,
        reply: oneshot::Sender<Option<SessionSnapshot>>,
    },
    AllSessions {
        reply: oneshot::Sender<Vec<SessionSnapshot>>,
    },
    GetRepoIdentity {
        reply: oneshot::Sender<RepoIdentity>,
    },
}

/// Async message-passing handle to a [`WorkspaceActor`] spawned on a dedicated blocking task of
/// the injected `tokio::runtime::Handle` (never stalls async Tokio worker threads!).
#[derive(Clone)]
pub struct WorkspaceActorHandle {
    tx: mpsc::Sender<ActorCmd>,
}

impl WorkspaceActorHandle {
    /// Spawns `actor` onto a dedicated blocking thread on `handle` with a bounded mailbox (`128`).
    #[must_use]
    pub fn spawn(mut actor: WorkspaceActor, handle: &tokio::runtime::Handle) -> Self {
        let (tx, mut rx) = mpsc::channel::<ActorCmd>(128);
        handle.spawn_blocking(move || {
            while let Some(cmd) = rx.blocking_recv() {
                match cmd {
                    ActorCmd::StartExplain { session_id, reply } => {
                        let _ = reply.send(actor.start_explain(&session_id));
                    }
                    ActorCmd::UpdateExplainProgress {
                        session_id,
                        expected_gen,
                        progress,
                        reply,
                    } => {
                        let _ = reply.send(actor.update_explain_progress(
                            &session_id,
                            expected_gen,
                            progress,
                        ));
                    }
                    ActorCmd::CompleteExplain {
                        session_id,
                        expected_gen,
                        headline,
                        summary,
                        murderboard_blocked,
                        objections,
                        reply,
                    } => {
                        let _ = reply.send(actor.complete_explain(
                            &session_id,
                            expected_gen,
                            headline,
                            summary,
                            murderboard_blocked,
                            objections,
                        ));
                    }
                    ActorCmd::FailExplain {
                        session_id,
                        expected_gen,
                        error,
                        reply,
                    } => {
                        let _ = reply.send(actor.fail_explain(&session_id, expected_gen, error));
                    }
                    ActorCmd::PrepareStaging { session_id, reply } => {
                        let _ = reply.send(actor.prepare_staging(&session_id));
                    }
                    ActorCmd::VerifyStaged {
                        session_id,
                        expected_gen,
                        reply,
                    } => {
                        let _ = reply.send(actor.verify_staged(&session_id, expected_gen));
                    }
                    ActorCmd::FinalizeStaging {
                        session_id,
                        expected_gen,
                        input,
                        reply,
                    } => {
                        let _ =
                            reply.send(actor.finalize_staging(&session_id, expected_gen, input));
                    }
                    ActorCmd::ApproveAndPromote {
                        session_id,
                        expected_gen,
                        approved_patch_sha256,
                        reply,
                    } => {
                        let _ = reply.send(actor.approve_and_promote(
                            &session_id,
                            expected_gen,
                            &approved_patch_sha256,
                        ));
                    }
                    ActorCmd::RejectRepair {
                        session_id,
                        expected_gen,
                        reason,
                        reply,
                    } => {
                        let _ = reply.send(actor.reject_repair(&session_id, expected_gen, reason));
                    }
                    ActorCmd::UndoRepair {
                        session_id,
                        explicit_backup_id,
                        force,
                        reply,
                    } => {
                        let _ = reply.send(actor.undo_repair(
                            &session_id,
                            explicit_backup_id.as_deref(),
                            force,
                        ));
                    }
                    ActorCmd::GetSession { session_id, reply } => {
                        let _ = reply.send(actor.session_snapshot(&session_id));
                    }
                    ActorCmd::AllSessions { reply } => {
                        let _ = reply.send(actor.all_sessions());
                    }
                    ActorCmd::GetRepoIdentity { reply } => {
                        let _ = reply.send(actor.repo_identity().clone());
                    }
                }
            }
        });
        Self { tx }
    }

    pub async fn start_explain(
        &self,
        session_id: CanonicalProblemId,
    ) -> Result<(RunGeneration, watch::Receiver<bool>)> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorCmd::StartExplain { session_id, reply })
            .await
            .map_err(|_| RepairError::Canceled)?;
        rx.await.map_err(|_| RepairError::Canceled)?
    }

    pub async fn complete_explain(
        &self,
        session_id: CanonicalProblemId,
        expected_gen: RunGeneration,
        headline: String,
        summary: String,
        murderboard_blocked: bool,
        objections: Vec<MurderboardObjection>,
    ) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorCmd::CompleteExplain {
                session_id,
                expected_gen,
                headline,
                summary,
                murderboard_blocked,
                objections,
                reply,
            })
            .await
            .map_err(|_| RepairError::Canceled)?;
        rx.await.map_err(|_| RepairError::Canceled)?
    }

    pub async fn prepare_staging(
        &self,
        session_id: CanonicalProblemId,
    ) -> Result<(StagingLease, watch::Receiver<bool>)> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorCmd::PrepareStaging { session_id, reply })
            .await
            .map_err(|_| RepairError::Canceled)?;
        rx.await.map_err(|_| RepairError::Canceled)?
    }

    pub async fn finalize_staging(
        &self,
        session_id: CanonicalProblemId,
        expected_gen: RunGeneration,
        input: FinalizeStagingInput,
    ) -> Result<(ApprovalViewModel, PatchDiffBundle)> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorCmd::FinalizeStaging {
                session_id,
                expected_gen,
                input,
                reply,
            })
            .await
            .map_err(|_| RepairError::Canceled)?;
        rx.await.map_err(|_| RepairError::Canceled)?
    }

    pub async fn approve_and_promote(
        &self,
        session_id: CanonicalProblemId,
        expected_gen: RunGeneration,
        approved_patch_sha256: String,
    ) -> Result<BackupManifest> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorCmd::ApproveAndPromote {
                session_id,
                expected_gen,
                approved_patch_sha256,
                reply,
            })
            .await
            .map_err(|_| RepairError::Canceled)?;
        rx.await.map_err(|_| RepairError::Canceled)?
    }

    pub async fn reject_repair(
        &self,
        session_id: CanonicalProblemId,
        expected_gen: RunGeneration,
        reason: String,
    ) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorCmd::RejectRepair {
                session_id,
                expected_gen,
                reason,
                reply,
            })
            .await
            .map_err(|_| RepairError::Canceled)?;
        rx.await.map_err(|_| RepairError::Canceled)?
    }

    pub async fn undo_repair(
        &self,
        session_id: CanonicalProblemId,
        explicit_backup_id: Option<String>,
        force: bool,
    ) -> Result<UndoOutcome> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorCmd::UndoRepair {
                session_id,
                explicit_backup_id,
                force,
                reply,
            })
            .await
            .map_err(|_| RepairError::Canceled)?;
        rx.await.map_err(|_| RepairError::Canceled)?
    }

    pub async fn session_snapshot(
        &self,
        session_id: CanonicalProblemId,
    ) -> Result<Option<SessionSnapshot>> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorCmd::GetSession { session_id, reply })
            .await
            .map_err(|_| RepairError::Canceled)?;
        rx.await.map_err(|_| RepairError::Canceled)
    }

    pub async fn update_explain_progress(
        &self,
        session_id: CanonicalProblemId,
        expected_gen: RunGeneration,
        progress: CouncilProgress,
    ) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorCmd::UpdateExplainProgress {
                session_id,
                expected_gen,
                progress,
                reply,
            })
            .await
            .map_err(|_| RepairError::Canceled)?;
        rx.await.map_err(|_| RepairError::Canceled)?
    }

    pub async fn fail_explain(
        &self,
        session_id: CanonicalProblemId,
        expected_gen: RunGeneration,
        error: String,
    ) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorCmd::FailExplain {
                session_id,
                expected_gen,
                error,
                reply,
            })
            .await
            .map_err(|_| RepairError::Canceled)?;
        rx.await.map_err(|_| RepairError::Canceled)?
    }

    pub async fn verify_staged(
        &self,
        session_id: CanonicalProblemId,
        expected_gen: RunGeneration,
    ) -> Result<bool> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorCmd::VerifyStaged {
                session_id,
                expected_gen,
                reply,
            })
            .await
            .map_err(|_| RepairError::Canceled)?;
        rx.await.map_err(|_| RepairError::Canceled)?
    }

    pub async fn all_sessions(&self) -> Result<Vec<SessionSnapshot>> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorCmd::AllSessions { reply })
            .await
            .map_err(|_| RepairError::Canceled)?;
        rx.await.map_err(|_| RepairError::Canceled)
    }

    pub async fn repo_identity(&self) -> Result<RepoIdentity> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorCmd::GetRepoIdentity { reply })
            .await
            .map_err(|_| RepairError::Canceled)?;
        rx.await.map_err(|_| RepairError::Canceled)
    }
}

fn read_text_for_diff(path: &Path) -> (Option<String>, bool) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return (None, false);
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return (None, false);
    }
    if meta.len() > MAX_DIFF_TEXT_BYTES {
        let digest = hash_file_streaming(path)
            .map(|(_, h)| h)
            .unwrap_or_else(|_| "unreadable".to_owned());
        return (
            Some(format!(
                "[oversized file omitted from inline diff: {} bytes, sha256={digest}]\n",
                meta.len()
            )),
            true,
        );
    }
    let Ok(bytes) = fs::read(path) else {
        return (None, false);
    };
    if bytes.contains(&0) || std::str::from_utf8(&bytes).is_err() {
        let digest = hash_file_streaming(path)
            .map(|(_, h)| h)
            .unwrap_or_else(|_| "unreadable".to_owned());
        return (
            Some(format!(
                "[binary file omitted from inline diff: {} bytes, sha256={digest}]\n",
                bytes.len()
            )),
            true,
        );
    }
    (Some(String::from_utf8_lossy(&bytes).into_owned()), false)
}

fn hash_optional_regular_file(path: &Path) -> Result<Option<String>> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(RepairError::PolicyViolation(format!(
            "blocked symlink in live workspace: `{}`",
            path.display()
        ))),
        Ok(meta) if meta.is_file() => Ok(Some(hash_file_streaming(path)?.1)),
        Ok(_) => Err(RepairError::PolicyViolation(format!(
            "unsupported non-regular file in live workspace: `{}`",
            path.display()
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(RepairError::Io(e)),
    }
}

fn validate_promote_targets_and_live_toctou(
    ws_root: &Path,
    patch_root: &Path,
    touched: &[String],
    live_before_digests: &BTreeMap<String, Option<String>>,
) -> Result<()> {
    let canon_live_root = fs::canonicalize(ws_root)?;
    let canon_patch_root = fs::canonicalize(patch_root)?;
    for rel_str in touched {
        let rel = Path::new(rel_str);
        validate_rel_path(rel)?;
        if path_has_symlink_component(ws_root, rel) || path_has_symlink_component(patch_root, rel) {
            return Err(RepairError::PolicyViolation(format!(
                "blocked symlink during promote preflight: `{rel_str}`"
            )));
        }
        let live_path = ws_root.join(rel);
        let wt_path = patch_root.join(rel);
        if !canonical_path_within_root(&canon_live_root, &live_path)
            || !canonical_path_within_root(&canon_patch_root, &wt_path)
        {
            return Err(RepairError::PolicyViolation(format!(
                "blocked path escape during promote preflight: `{rel_str}`"
            )));
        }
        if let Some(expected_live) = live_before_digests.get(rel_str) {
            let current_live = hash_optional_regular_file(&live_path)?;
            let matches = match (expected_live.as_deref(), current_live.as_deref()) {
                (Some(a), Some(b)) => ct_eq(a.as_bytes(), b.as_bytes()),
                (None, None) => true,
                _ => false,
            };
            if !matches {
                return Err(RepairError::ToctouViolation(format!(
                    "live workspace file `{rel_str}` changed after staging approval snapshot"
                )));
            }
        }
    }
    Ok(())
}

fn ensure_git_tracked_tree_clean(ws_root: &Path) -> Result<()> {
    let out = safe_git_command(ws_root)
        .args(["status", "--porcelain", "--untracked-files=no"])
        .output()?;
    if !out.status.success() {
        return Err(RepairError::PolicyViolation(format!(
            "refusing isolated worktree staging: git status failed ({})",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let dirty: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim_end)
        .filter(|l| !l.trim().is_empty())
        .take(5)
        .map(ToOwned::to_owned)
        .collect();
    if !dirty.is_empty() {
        return Err(RepairError::PolicyViolation(format!(
            "refusing isolated worktree staging with dirty tracked files: {}",
            dirty.join(", ")
        )));
    }
    Ok(())
}

fn revert_in_place_with_created(
    journal: &JournalStore,
    workspace_root: &Path,
    bk_id: &str,
    before_snapshot: &MerkleSnapshot,
) -> Result<()> {
    let mut manifest = journal.load_backup(bk_id)?;
    let after_snap = snapshot_merkle_tree(workspace_root)?;
    let snap_diff = diff_merkle_snapshots(before_snapshot, &after_snap);
    for created in snap_diff.created {
        if !manifest.files.iter().any(|f| f.rel_path == created) {
            manifest.files.push(crate::journal::BackupFileEntry {
                rel_path: created,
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
    }
    let backup_dir = journal.backups_dir().join(bk_id);
    let body = serde_json::to_vec_pretty(&manifest)?;
    let tmp = backup_dir.join(format!(".manifest-rej-{}.json", random_hex(6)));
    write_private_file(&tmp, &body)?;
    if let Err(e) = fs::rename(&tmp, backup_dir.join("manifest.json")) {
        let _ = fs::remove_file(&tmp);
        return Err(RepairError::Io(e));
    }
    let _ = journal.revert_rejected_in_place(bk_id)?;
    Ok(())
}

fn resolve_command_binary(raw: &str) -> Result<PathBuf> {
    let p = Path::new(raw);
    if p.is_absolute() {
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
        return Err(RepairError::PolicyViolation(format!(
            "verify/build command binary not found: `{raw}`"
        )));
    }
    if raw.contains('/') || raw.contains('\\') || raw.contains("..") {
        return Err(RepairError::PolicyViolation(format!(
            "relative path verify/build binary disallowed: `{raw}`"
        )));
    }
    if let Some(path_os) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_os) {
            let cand = dir.join(raw);
            if let Ok(meta) = fs::metadata(&cand)
                && meta.is_file()
            {
                return Ok(cand);
            }
        }
    }
    Err(RepairError::PolicyViolation(format!(
        "verify/build command `{raw}` not found on PATH"
    )))
}

fn probe_repo_identity(workspace_root: &Path) -> RepoIdentity {
    let is_git_repo = workspace_root.join(".git").exists();
    if !is_git_repo {
        return RepoIdentity {
            workspace_root: workspace_root.to_path_buf(),
            is_git_repo: false,
            branch: None,
            head_oid: None,
        };
    }
    let branch = safe_git_command(workspace_root)
        .args(["rev-parse", "--abbrev-ref", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .filter(|s| !s.is_empty());
    let head_oid = safe_git_command(workspace_root)
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .filter(|s| !s.is_empty());
    RepoIdentity {
        workspace_root: workspace_root.to_path_buf(),
        is_git_repo: true,
        branch,
        head_oid,
    }
}
