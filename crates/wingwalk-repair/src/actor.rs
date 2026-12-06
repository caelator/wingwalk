#![forbid(unsafe_code)]

//! Algebraic, generation-fenced [`WorkspaceActor`] and async [`WorkspaceActorHandle`].
//!
//! Replaces the 5 fragmented parallel maps (`explains`, `repairs`, `staged`, `backups`, `controls`)
//! and private `OwnedRuntime` with a single-owner actor running on an injected Tokio `Handle`,
//! monotonic [`RunGeneration`] fencing against stale task overwrites, and durable WAL + disk backups.

use crate::diff::{
    DiffClassificationContext, FileDiffInput, PatchDiffBundle, compute_patch_bundle,
};
use crate::error::{RepairError, Result};
use crate::gc::{
    DEFAULT_BACKUP_TTL_MS, GcReport, ProcessLiveness, SystemProcessLiveness, WORKTREE_OWNER_FILE,
    WorktreeOwnerMarker, gc_orphaned_worktrees_and_backups,
};
use crate::journal::{
    BackupManifest, JournalStore, UndoOutcome, WalEventKind, stream_copy_atomic_workspace,
};
use crate::merkle::{
    MerkleSnapshot, compute_staged_patch_digest, diff_merkle_snapshots, snapshot_merkle_tree,
};
use crate::policy::{
    RepairPolicy, canonical_path_within_root, enforce_extension_policy, path_has_symlink_component,
    safe_git_command, validate_rel_path,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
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
use wingwalk_sandbox::{create_private_dir_unique, write_private_file};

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

        // Write owner PID marker in the git worktree admin directory so startup GC can safely
        // identify dead vs live worktrees without touching live sessions.
        let marker = WorktreeOwnerMarker {
            pid,
            created_at_ms: clock.now_ms(),
            workspace_root: workspace_root.to_path_buf(),
        };
        if let Ok(marker_bytes) = serde_json::to_vec_pretty(&marker) {
            let admin_dir = workspace_root.join(".git").join("worktrees").join(&wt_name);
            if admin_dir.is_dir() {
                let _ = write_private_file(&admin_dir.join(WORKTREE_OWNER_FILE), &marker_bytes);
            }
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

struct ActiveStaging {
    generation: RunGeneration,
    patch_root: PathBuf,
    isolation_guard: Option<IsolationGuard>,
    before_snapshot: MerkleSnapshot,
    /// When running in-place (`!isolated_worktree`), pre-existing files are backed up to disk
    /// BEFORE mutation so reject can restore even `> 2 MiB` files without ever deleting them!
    in_place_backup_id: Option<String>,
    /// Finalized staged file list and digest once `finalize_staging` succeeds.
    touched: Vec<String>,
    patch_sha256: Option<String>,
    cancel_tx: watch::Sender<bool>,
}

struct SessionRecord {
    session_id: CanonicalProblemId,
    explain: ExplainState,
    explain_cancel: Option<watch::Sender<bool>>,
    repair: RepairState,
    staging: Option<ActiveStaging>,
}

impl SessionRecord {
    fn new(session_id: CanonicalProblemId) -> Self {
        Self {
            session_id,
            explain: ExplainState::Idle,
            explain_cancel: None,
            repair: RepairState::Idle,
            staging: None,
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

impl WorkspaceActor {
    /// Initializes a [`WorkspaceActor`], opens its durable [`JournalStore`], and caches [`RepoIdentity`].
    pub fn new(
        policy: RepairPolicy,
        journal_dir: impl Into<PathBuf>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self> {
        let journal = JournalStore::open(journal_dir, clock.clone())?;
        let repo_identity = probe_repo_identity(&policy.workspace_root);
        Ok(Self {
            policy,
            journal,
            clock,
            next_gen: 0,
            repo_identity,
            sessions: BTreeMap::new(),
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

    fn ensure_session(&mut self, session_id: &CanonicalProblemId) -> &mut SessionRecord {
        self.sessions
            .entry(session_id.as_str().to_owned())
            .or_insert_with(|| SessionRecord::new(session_id.clone()))
    }

    /// Starts a new explain run for `session_id`, cancelling any previous explain generation
    /// and returning `(RunGeneration, watch::Receiver<bool>)`.
    pub fn start_explain(
        &mut self,
        session_id: &CanonicalProblemId,
    ) -> (RunGeneration, watch::Receiver<bool>) {
        let generation = self.alloc_gen();
        let now_ms = self.clock.now_ms();
        let (tx, rx) = watch::channel(false);
        let rec = self.ensure_session(session_id);
        if let Some(prev) = rec.explain_cancel.replace(tx) {
            let _ = prev.send(true);
        }
        rec.explain = ExplainState::Running {
            generation,
            started_at_ms: now_ms,
            progress: None,
        };
        (generation, rx)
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
    pub fn prepare_staging(
        &mut self,
        session_id: &CanonicalProblemId,
    ) -> Result<(StagingLease, watch::Receiver<bool>)> {
        let generation = self.alloc_gen();
        let now_ms = self.clock.now_ms();
        let ws_root = self.policy.workspace_root.clone();

        let (patch_root, isolation_guard, isolated_worktree) = if self.policy.isolated_worktree {
            let guard = if ws_root.join(".git").exists() {
                match WorktreeGuard::create(&ws_root, self.clock.as_ref()) {
                    Ok(wt) => IsolationGuard::Worktree(wt),
                    Err(_) => {
                        IsolationGuard::StagingCopy(StagingDirGuard::copy_workspace(&ws_root)?)
                    }
                }
            } else {
                IsolationGuard::StagingCopy(StagingDirGuard::copy_workspace(&ws_root)?)
            };
            let p = guard.path().to_path_buf();
            (p, Some(guard), true)
        } else {
            (ws_root.clone(), None, false)
        };

        let before_snapshot = snapshot_merkle_tree(&patch_root)?;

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
        let rec = self.ensure_session(session_id);
        if let Some(prev) = rec.staging.take() {
            let _ = prev.cancel_tx.send(true);
        }
        rec.repair = RepairState::Staging {
            generation,
            started_at_ms: now_ms,
        };
        rec.staging = Some(ActiveStaging {
            generation,
            patch_root: patch_root.clone(),
            isolation_guard,
            before_snapshot,
            in_place_backup_id,
            touched: Vec::new(),
            patch_sha256: None,
            cancel_tx,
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

        // Read before/after texts for Myers unified diff generation.
        // For isolated worktrees, before-text comes from the untouched live workspace (or
        // in-place disk backup when `!isolated_worktree`).
        let mut owned_pairs: Vec<(String, Option<String>, Option<String>)> =
            Vec::with_capacity(touched.len());
        let in_place_manifest = if let Some(ref bk_id) = active.in_place_backup_id {
            Some(self.journal.load_backup(bk_id)?)
        } else {
            None
        };

        for rel_str in &touched {
            let rel = Path::new(rel_str);
            let old_text = if active.isolation_guard.is_some() {
                read_text_lossy_if_file(&ws_root.join(rel))
            } else if let Some(ref manifest) = in_place_manifest {
                manifest
                    .files
                    .iter()
                    .find(|f| f.rel_path == *rel_str)
                    .and_then(|f| f.backup_blob.as_ref())
                    .and_then(|blob_rel| {
                        let blob_path = self
                            .journal
                            .backups_dir()
                            .join(&manifest.backup_id)
                            .join(blob_rel);
                        read_text_lossy_if_file(&blob_path)
                    })
            } else {
                None
            };
            let new_text = read_text_lossy_if_file(&active.patch_root.join(rel));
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
            worktree_verify_passed: input.worktree_verify_passed,
            isolated_worktree: isolated,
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
        approval_vm.worktree_verify_passed = input.worktree_verify_passed;
        approval_vm.isolated_worktree = isolated;

        active.touched = touched.clone();
        active.patch_sha256 = Some(patch_sha256.clone());

        let staged_summary = StagedPatchSummary {
            patch_sha256: patch_sha256.clone(),
            touched_files: touched,
            preview_diff: bundle.preview_diff.clone(),
            diff_truncated: bundle.diff_truncated,
            risk_tier: bundle.risk_tier,
            isolated_worktree: isolated,
            worktree_verify_passed: input.worktree_verify_passed,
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

    /// Approves and atomically promotes a staged patch after TOCTOU SHA-256 verification and
    /// durable streaming disk backup creation.
    pub fn approve_and_promote(
        &mut self,
        session_id: &CanonicalProblemId,
        expected_gen: RunGeneration,
        approved_patch_sha256: &str,
    ) -> Result<BackupManifest> {
        let ws_root = self.policy.workspace_root.clone();
        let rec = self
            .sessions
            .get_mut(session_id.as_str())
            .ok_or_else(|| RepairError::SessionNotFound(session_id.as_str().to_owned()))?;

        let active_gen = match &rec.repair {
            RepairState::AwaitingApproval { generation, .. } => *generation,
            _ => {
                return Err(RepairError::InvalidTransition {
                    session_id: session_id.as_str().to_owned(),
                    detail: "repair is not awaiting approval".into(),
                });
            }
        };
        if active_gen != expected_gen {
            return Err(RepairError::StaleGeneration {
                expected: expected_gen.0,
                actual: active_gen.0,
            });
        }

        let staged = rec
            .staging
            .take()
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

        // TOCTOU check #1: caller's approved digest matches staged digest.
        if !ct_eq(approved_patch_sha256.as_bytes(), expected_digest.as_bytes()) {
            rec.repair = RepairState::Failed {
                generation: expected_gen,
                error: "approved patch digest does not match staged digest".into(),
            };
            return Err(RepairError::ToctouViolation(
                "approved patch digest mismatch".into(),
            ));
        }

        // TOCTOU check #2: recompute live on-disk staged digest right before promotion.
        let live_staged_digest = compute_staged_patch_digest(&staged.patch_root, &staged.touched)?;
        if !ct_eq(live_staged_digest.as_bytes(), expected_digest.as_bytes()) {
            rec.repair = RepairState::Failed {
                generation: expected_gen,
                error: "staged files mutated on disk after approval".into(),
            };
            return Err(RepairError::ToctouViolation(
                "staged patch files changed on disk after approval".into(),
            ));
        }

        // Create durable streaming disk backup (or reuse in-place backup covering touched files).
        let backup_id = if staged.isolation_guard.is_some() {
            let manifest = self.journal.create_streaming_backup(
                session_id.as_str(),
                expected_gen.0,
                &ws_root,
                &staged.touched,
                expected_digest,
            )?;
            let bk_id = manifest.backup_id.clone();
            rec.repair = RepairState::Promoting {
                generation: expected_gen,
                backup_id: bk_id.clone(),
                patch_sha256: expected_digest.clone(),
            };

            let canon_live_root = fs::canonicalize(&ws_root)?;
            let canon_patch_root = fs::canonicalize(&staged.patch_root)?;

            for rel_str in &staged.touched {
                let rel = Path::new(rel_str);
                validate_rel_path(rel)?;
                if path_has_symlink_component(&ws_root, rel)
                    || path_has_symlink_component(&staged.patch_root, rel)
                {
                    return Err(RepairError::PolicyViolation(format!(
                        "blocked symlink during promote: `{rel_str}`"
                    )));
                }
                let live_path = ws_root.join(rel);
                let wt_path = staged.patch_root.join(rel);
                if !canonical_path_within_root(&canon_live_root, &live_path)
                    || !canonical_path_within_root(&canon_patch_root, &wt_path)
                {
                    return Err(RepairError::PolicyViolation(format!(
                        "blocked path escape during promote: `{rel_str}`"
                    )));
                }

                if wt_path.is_file() {
                    stream_copy_atomic_workspace(&wt_path, &live_path)?;
                } else if live_path.is_file() {
                    fs::remove_file(&live_path)?;
                }
            }
            bk_id
        } else {
            let Some(bk_id) = staged.in_place_backup_id.clone() else {
                return Err(RepairError::ToctouViolation(
                    "missing pre-mutation in-place backup".into(),
                ));
            };
            // Also register any newly created files (that didn't exist in before_snapshot) into manifest.
            let mut manifest = self.journal.load_backup(&bk_id)?;
            for rel_str in &staged.touched {
                if !manifest.files.iter().any(|f| f.rel_path == *rel_str) {
                    manifest.files.push(crate::journal::BackupFileEntry {
                        rel_path: rel_str.clone(),
                        existed_before: false,
                        before_sha256: None,
                        before_size: 0,
                        backup_blob: None,
                        applied_sha256: None,
                        applied_deleted: false,
                    });
                }
            }
            let backup_dir = self.journal.backups_dir().join(&bk_id);
            let body = serde_json::to_vec_pretty(&manifest)?;
            let tmp = backup_dir.join(format!(".manifest-upd-{}.json", random_hex(6)));
            write_private_file(&tmp, &body)?;
            fs::rename(&tmp, backup_dir.join("manifest.json"))?;
            bk_id
        };

        // Record post-promotion live digests for 3-way undo conflict detection.
        let finalized_manifest = self.journal.record_applied_state(&backup_id)?;
        let can_revert = !finalized_manifest.files.is_empty();

        rec.repair = RepairState::Applied {
            generation: expected_gen,
            backup_id: backup_id.clone(),
            patch_sha256: expected_digest.clone(),
            files_modified: staged.touched.clone(),
            verified: true,
            can_revert,
        };

        // Dropping `staged` cleans up the isolated worktree / staging dir cleanly.
        drop(staged);

        self.journal.append_wal(
            session_id.as_str(),
            expected_gen.0,
            WalEventKind::Promoted {
                backup_id,
                patch_sha256: finalized_manifest.patch_sha256.clone(),
            },
        )?;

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
            // Restore all pre-existing files (including >2 MiB files!) from durable streaming backup,
            // and delete any newly created files tracked in touched or diff.
            let mut manifest = self.journal.load_backup(bk_id)?;
            let after_snap = snapshot_merkle_tree(&self.policy.workspace_root)?;
            let snap_diff = diff_merkle_snapshots(&staged.before_snapshot, &after_snap);
            for created in snap_diff.created {
                if !manifest.files.iter().any(|f| f.rel_path == created) {
                    manifest.files.push(crate::journal::BackupFileEntry {
                        rel_path: created,
                        existed_before: false,
                        before_sha256: None,
                        before_size: 0,
                        backup_blob: None,
                        applied_sha256: None,
                        applied_deleted: false,
                    });
                }
            }
            let backup_dir = self.journal.backups_dir().join(bk_id);
            let body = serde_json::to_vec_pretty(&manifest)?;
            let tmp = backup_dir.join(format!(".manifest-rej-{}.json", random_hex(6)));
            write_private_file(&tmp, &body)?;
            fs::rename(&tmp, backup_dir.join("manifest.json"))?;

            let _ = self.journal.revert_rejected_in_place(bk_id)?;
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
                rec.repair = RepairState::Reverted {
                    generation: rev_gen,
                    backup_id,
                };
            }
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
        reply: oneshot::Sender<(RunGeneration, watch::Receiver<bool>)>,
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
    PrepareStaging {
        session_id: CanonicalProblemId,
        reply: oneshot::Sender<Result<(StagingLease, watch::Receiver<bool>)>>,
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
    GetRepoIdentity {
        reply: oneshot::Sender<RepoIdentity>,
    },
}

/// Async message-passing handle to a [`WorkspaceActor`] spawned on an injected
/// `tokio::runtime::Handle` (zero `OwnedRuntime`, zero `RwLock` poisoning).
#[derive(Clone)]
pub struct WorkspaceActorHandle {
    tx: mpsc::Sender<ActorCmd>,
}

impl WorkspaceActorHandle {
    /// Spawns `actor` onto the provided `tokio::runtime::Handle` with a bounded mailbox.
    #[must_use]
    pub fn spawn(mut actor: WorkspaceActor, handle: &tokio::runtime::Handle) -> Self {
        let (tx, mut rx) = mpsc::channel::<ActorCmd>(128);
        handle.spawn(async move {
            while let Some(cmd) = rx.recv().await {
                match cmd {
                    ActorCmd::StartExplain { session_id, reply } => {
                        let _ = reply.send(actor.start_explain(&session_id));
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
                    ActorCmd::PrepareStaging { session_id, reply } => {
                        let _ = reply.send(actor.prepare_staging(&session_id));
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
        rx.await.map_err(|_| RepairError::Canceled)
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

    pub async fn repo_identity(&self) -> Result<RepoIdentity> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorCmd::GetRepoIdentity { reply })
            .await
            .map_err(|_| RepairError::Canceled)?;
        rx.await.map_err(|_| RepairError::Canceled)
    }
}

fn read_text_lossy_if_file(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    fs::read(path)
        .ok()
        .map(|b| String::from_utf8_lossy(&b).into_owned())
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
