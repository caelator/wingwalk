#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use wingwalk_core::clock::MockClock;
use wingwalk_core::crypto::random_hex;
use wingwalk_protocol::{ApprovalGateKind, CanonicalProblemId, RiskFlagKind, RiskTier};
use wingwalk_repair::{
    DiffClassificationContext, ExplainState, FileDiffInput, FinalizeStagingInput, JournalStore,
    ProcessLiveness, RepairError, RepairPolicy, RepairState, UndoOutcome, WORKTREE_OWNER_FILE,
    WalEventKind, WorkspaceActor, WorkspaceActorHandle, WorktreeOwnerMarker,
    audit_repo_for_github_push, compute_patch_bundle, compute_unified_diff, diff_merkle_snapshots,
    gc_orphaned_worktrees_and_backups, scan_text_for_hygiene, snapshot_merkle_tree,
};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!("ww-repair-{tag}-{}", random_hex(8)));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn git_in(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Wingwalk Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Wingwalk Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_git_repo(dir: &Path) {
    git_in(dir, &["init", "-b", "main"]);
    git_in(dir, &["config", "commit.gpgsign", "false"]);
}

fn git_apply_stdin(dir: &Path, check_only: bool, diff: &str) -> std::process::Output {
    let mut cmd = Command::new("git");
    cmd.current_dir(dir)
        .arg("apply")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null");
    if check_only {
        cmd.arg("--check");
    }
    cmd.arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(diff.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

struct MockLiveness {
    alive: BTreeSet<u32>,
}

impl ProcessLiveness for MockLiveness {
    fn is_pid_alive(&self, pid: u32) -> bool {
        self.alive.contains(&pid)
    }
}

#[test]
fn myers_unified_diff_passes_git_apply_on_multi_hunk_inserts_deletes_and_eof_newlines() {
    let tmp = TempDir::new("myers-git-apply");
    let repo = tmp.path();
    init_git_repo(repo);

    fs::create_dir_all(repo.join("src")).unwrap();

    // 1. Multi-hunk edit (two distant edits > 10 lines apart).
    let old_multi = (1..=20)
        .map(|i| format!("line {i:02}\n"))
        .collect::<String>();
    let new_multi = (1..=20)
        .map(|i| match i {
            2 => "line 02 edited\ninserted after 02\n".to_owned(),
            17 => "line 17 replaced\n".to_owned(),
            18 => String::new(), // deleted line 18
            _ => format!("line {i:02}\n"),
        })
        .collect::<String>();

    // 2. No trailing newline -> trailing newline added.
    let old_no_nl = "alpha\nbeta";
    let new_with_nl = "alpha\nbeta\n";

    // 3. File to delete.
    let old_delete = "obsolete 1\nobsolete 2\n";

    // 4. Brand-new file to create (without trailing newline).
    let new_created = "pub fn fresh() -> u32 { 42 }";

    fs::write(repo.join("src/multi.rs"), &old_multi).unwrap();
    fs::write(repo.join("src/eof.txt"), old_no_nl).unwrap();
    fs::write(repo.join("src/obsolete.rs"), old_delete).unwrap();
    git_in(repo, &["add", "."]);
    git_in(repo, &["commit", "-m", "initial"]);

    let bundle = compute_patch_bundle(
        &[
            FileDiffInput {
                path: "src/multi.rs",
                old_text: Some(&old_multi),
                new_text: Some(&new_multi),
            },
            FileDiffInput {
                path: "src/eof.txt",
                old_text: Some(old_no_nl),
                new_text: Some(new_with_nl),
            },
            FileDiffInput {
                path: "src/obsolete.rs",
                old_text: Some(old_delete),
                new_text: None,
            },
            FileDiffInput {
                path: "src/created.rs",
                old_text: None,
                new_text: Some(new_created),
            },
        ],
        &DiffClassificationContext::default(),
    );

    // Verify multiple `@@` hunks emitted for `src/multi.rs`.
    let hunk_count = bundle
        .full_diff
        .lines()
        .filter(|l| l.starts_with("@@ "))
        .count();
    assert!(
        hunk_count >= 5,
        "expected >=5 hunks (2 in multi + 1 eof + 1 delete + 1 create), got {hunk_count}:\n{}",
        bundle.full_diff
    );

    // `git apply --check -` MUST succeed!
    let check_out = git_apply_stdin(repo, true, &bundle.full_diff);
    assert!(
        check_out.status.success(),
        "git apply --check failed: {}\ndiff:\n{}",
        String::from_utf8_lossy(&check_out.stderr),
        bundle.full_diff
    );

    // Actually apply the patch via `git apply -` and verify exact byte-for-byte output!
    let apply_out = git_apply_stdin(repo, false, &bundle.full_diff);
    assert!(
        apply_out.status.success(),
        "git apply failed: {}",
        String::from_utf8_lossy(&apply_out.stderr)
    );

    assert_eq!(
        fs::read_to_string(repo.join("src/multi.rs")).unwrap(),
        new_multi
    );
    assert_eq!(
        fs::read_to_string(repo.join("src/eof.txt")).unwrap(),
        new_with_nl
    );
    assert!(!repo.join("src/obsolete.rs").exists());
    assert_eq!(
        fs::read_to_string(repo.join("src/created.rs")).unwrap(),
        new_created
    );

    // Identical input produces None.
    assert!(compute_unified_diff("src/same.rs", Some("same\n"), Some("same\n"), 3).is_none());
}

#[test]
fn diff_security_gate_scans_untruncated_added_and_removed_lines_into_risk_tier() {
    // Pad the diff beyond preview_cap_bytes=256 so the safety removal sits past the preview cutoff!
    let mut old_src = String::from("#![forbid(unsafe_code)]\n");
    let mut new_src = String::new();
    for i in 0..40 {
        let line = format!("pub fn helper_{i:02}() -> usize {{ {i} }}\n");
        old_src.push_str(&line);
        new_src.push_str(&format!(
            "pub fn helper_{i:02}() -> usize {{ {} }}\n",
            i + 1
        ));
    }

    let ctx = DiffClassificationContext {
        gate_kind: ApprovalGateKind::LivePromote,
        preview_cap_bytes: 256,
        ..Default::default()
    };
    let bundle = compute_patch_bundle(
        &[FileDiffInput {
            path: "src/lib.rs",
            old_text: Some(&old_src),
            new_text: Some(&new_src),
        }],
        &ctx,
    );

    assert!(bundle.diff_truncated);
    assert_eq!(bundle.risk_tier, RiskTier::T3CriticalBlastRadius);
    assert!(
        bundle
            .risk_flags
            .iter()
            .any(|f| f.kind == RiskFlagKind::SafetyInvariantRemoval)
    );
    assert!(
        bundle
            .risk_flags
            .iter()
            .any(|f| f.kind == RiskFlagKind::LargeOrTruncatedDiff)
    );
}

#[test]
fn merkle_snapshot_catches_same_size_content_edit_and_worktree_git_tampering() {
    let tmp = TempDir::new("merkle-tamper");
    let main_repo = tmp.path().join("main-repo");
    fs::create_dir_all(&main_repo).unwrap();
    init_git_repo(&main_repo);
    fs::create_dir_all(main_repo.join("src")).unwrap();
    fs::write(
        main_repo.join("src/lib.rs"),
        "pub fn val() -> u32 { 111 }\n",
    )
    .unwrap();
    git_in(&main_repo, &["add", "."]);
    git_in(&main_repo, &["commit", "-m", "init"]);

    // Create a linked git worktree whose `.git` is a regular file pointing to `gitdir:` + `commondir`.
    let wt_dir = tmp.path().join("linked-wt");
    git_in(
        &main_repo,
        &[
            "worktree",
            "add",
            "--detach",
            wt_dir.to_str().unwrap(),
            "HEAD",
        ],
    );
    assert!(
        fs::symlink_metadata(wt_dir.join(".git")).unwrap().is_file(),
        "linked worktree .git must be a regular pointer file"
    );

    let before = snapshot_merkle_tree(&wt_dir).unwrap();

    // 1. Same-length byte modification in `src/lib.rs` MUST be caught by SHA-256 Merkle tree!
    fs::write(wt_dir.join("src/lib.rs"), "pub fn val() -> u32 { 222 }\n").unwrap();
    let after_src = snapshot_merkle_tree(&wt_dir).unwrap();
    let diff_src = diff_merkle_snapshots(&before, &after_src);
    assert_eq!(diff_src.modified, vec!["src/lib.rs"]);
    assert!(diff_src.git_tampered.is_empty());

    // 2. Tampering with a hook inside the resolved `commondir` of the linked worktree MUST be caught!
    let hooks_dir = main_repo.join(".git").join("hooks");
    fs::create_dir_all(&hooks_dir).unwrap();
    fs::write(hooks_dir.join("post-checkout"), "#!/bin/sh\necho pwned\n").unwrap();
    let after_hook = snapshot_merkle_tree(&wt_dir).unwrap();
    let diff_hook = diff_merkle_snapshots(&before, &after_hook);
    assert!(
        diff_hook
            .git_tampered
            .iter()
            .any(|p| p.contains("hooks/post-checkout")),
        "expected commondir hook tampering to be caught, got {:?}",
        diff_hook.git_tampered
    );

    // 3. Tampering directly with the `.git` pointer file itself MUST also be caught!
    fs::write(wt_dir.join(".git"), "gitdir: /tmp/evil\n").unwrap();
    let after_ptr = snapshot_merkle_tree(&wt_dir).unwrap();
    let diff_ptr = diff_merkle_snapshots(&before, &after_ptr);
    assert!(diff_ptr.git_tampered.iter().any(|p| p == ".git"));
}

#[test]
fn large_file_over_2mib_is_preserved_on_reject_and_never_deleted() {
    let tmp = TempDir::new("large-file-reject");
    let ws = tmp.path().join("ws");
    let journal_dir = tmp.path().join("journal");
    fs::create_dir_all(ws.join("src")).unwrap();

    // Create a pre-existing 2.5 MiB source file (> 2 MiB legacy backup cap!).
    let large_original: Vec<u8> = (0..2_600_000_usize)
        .map(|i| b'a' + (i % 26) as u8)
        .collect();
    let large_path = ws.join("src/big_table.rs");
    fs::write(&large_path, &large_original).unwrap();

    let clock = Arc::new(MockClock::new(1_767_225_600_000));
    let mut policy = RepairPolicy::new(&ws);
    policy.isolated_worktree = false; // In-place mode — where legacy code deleted >2 MiB files!
    let mut actor = WorkspaceActor::new(policy, &journal_dir, clock).unwrap();
    let sid = CanonicalProblemId::parse("session:large-file").unwrap();

    let (lease, _cancel) = actor.prepare_staging(&sid).unwrap();
    assert!(!lease.isolated_worktree);

    // Simulate an AI patch modifying the >2.5 MiB file AND creating a brand-new file.
    fs::write(&large_path, b"// truncated by bad patch\n").unwrap();
    let new_file = ws.join("src/extra_created.rs");
    fs::write(&new_file, b"pub fn temp() {}\n").unwrap();

    let (vm, bundle) = actor
        .finalize_staging(&sid, lease.generation, FinalizeStagingInput::default())
        .unwrap();
    assert!(vm.diff_truncated && bundle.diff_truncated);
    assert!(matches!(
        vm.risk_tier,
        RiskTier::T2HighImpact | RiskTier::T3CriticalBlastRadius
    ));
    assert!(
        vm.risk_flags
            .iter()
            .any(|f| f.kind == RiskFlagKind::LargeOrTruncatedDiff)
    );

    // Reject the repair!
    actor
        .reject_repair(&sid, lease.generation, "user rejected bad patch")
        .unwrap();

    // Pre-existing >2.5 MiB file MUST still exist and match byte-for-byte!
    assert!(
        large_path.is_file(),
        "> 2 MiB file must NEVER be deleted on reject"
    );
    assert_eq!(fs::read(&large_path).unwrap(), large_original);
    // Newly created file MUST be removed cleanly.
    assert!(
        !new_file.exists(),
        "newly created file must be removed on reject"
    );
}

#[test]
fn durable_disk_backup_survives_drop_reload_and_enforces_three_way_undo_check() {
    let tmp = TempDir::new("durable-backup-undo");
    let ws = tmp.path().join("ws");
    let journal_dir = tmp.path().join("journal");
    fs::create_dir_all(ws.join("src")).unwrap();
    init_git_repo(&ws);
    fs::write(ws.join("src/lib.rs"), "pub fn answer() -> u32 { 41 }\n").unwrap();
    git_in(&ws, &["add", "."]);
    git_in(&ws, &["commit", "-m", "initial"]);

    let clock = Arc::new(MockClock::new(1_767_225_600_000));
    let sid = CanonicalProblemId::parse("session:durable-undo").unwrap();

    // Actor #1 stages, promotes, writes durable backup + WAL, then is DROPPED (simulating relaunch).
    let backup_id = {
        let mut actor =
            WorkspaceActor::new(RepairPolicy::new(&ws), &journal_dir, clock.clone()).unwrap();
        let (lease, _cancel) = actor.prepare_staging(&sid).unwrap();
        assert!(lease.isolated_worktree);

        fs::write(
            lease.patch_root.join("src/lib.rs"),
            "pub fn answer() -> u32 { 42 }\n",
        )
        .unwrap();
        fs::write(
            lease.patch_root.join("src/added.rs"),
            "pub const OK: bool = true;\n",
        )
        .unwrap();

        let (vm, _bundle) = actor
            .finalize_staging(&sid, lease.generation, FinalizeStagingInput::default())
            .unwrap();
        let manifest = actor
            .approve_and_promote(&sid, lease.generation, &vm.patch_sha256)
            .unwrap();

        assert_eq!(
            fs::read_to_string(ws.join("src/lib.rs")).unwrap(),
            "pub fn answer() -> u32 { 42 }\n"
        );
        assert!(ws.join("src/added.rs").is_file());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let manifest_mode = fs::metadata(
                journal_dir
                    .join("backups")
                    .join(&manifest.backup_id)
                    .join("manifest.json"),
            )
            .unwrap()
            .permissions()
            .mode()
                & 0o777;
            assert_eq!(
                manifest_mode, 0o600,
                "backup manifest must have 0o600 perms"
            );
        }

        manifest.backup_id
    };

    // Simulate user editing `src/lib.rs` AFTER relaunch.
    fs::write(ws.join("src/lib.rs"), "pub fn answer() -> u32 { 99 }\n").unwrap();

    // Fresh JournalStore + Actor #2 after drop/reload.
    let reloaded_journal = JournalStore::open(&journal_dir, clock.clone()).unwrap();
    let wal = reloaded_journal.read_wal().unwrap();
    assert!(
        wal.iter()
            .any(|e| matches!(e.kind, WalEventKind::Promoted { .. })),
        "WAL must persist Promoted event across reload"
    );

    let mut actor2 = WorkspaceActor::new(RepairPolicy::new(&ws), &journal_dir, clock).unwrap();

    // No prior HTTP response is available after restart. UI undo uses only the session.
    assert!(matches!(actor2.session_snapshot(&sid).unwrap().repair,
        RepairState::Applied { backup_id: ref id, can_revert: true, .. } if id == &backup_id));
    // 3-way undo check MUST detect user edit conflict and refuse to clobber 99.
    let conflict = actor2.undo_repair(&sid, None, false).unwrap();
    assert_eq!(
        conflict,
        UndoOutcome::Conflict {
            conflicting_paths: vec!["src/lib.rs".into()]
        }
    );
    assert_eq!(
        fs::read_to_string(ws.join("src/lib.rs")).unwrap(),
        "pub fn answer() -> u32 { 99 }\n"
    );

    // Forced undo restores original pre-patch file (`41`) and deletes created file (`src/added.rs`).
    let restored = actor2.undo_repair(&sid, Some(&backup_id), true).unwrap();
    assert!(matches!(restored, UndoOutcome::Restored { .. }));
    assert_eq!(
        fs::read_to_string(ws.join("src/lib.rs")).unwrap(),
        "pub fn answer() -> u32 { 41 }\n"
    );
    assert!(!ws.join("src/added.rs").exists());
}

#[tokio::test]
async fn workspace_actor_enforces_generation_fencing_and_toctou_protection() {
    let tmp = TempDir::new("actor-gen-fence");
    let ws = tmp.path().join("ws");
    let journal_dir = tmp.path().join("journal");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn x() -> u32 { 1 }\n").unwrap();

    let clock = Arc::new(MockClock::new(1_767_225_600_000));
    let actor = WorkspaceActor::new(RepairPolicy::new(&ws), &journal_dir, clock).unwrap();
    let handle = WorkspaceActorHandle::spawn(actor, &tokio::runtime::Handle::current());
    let sid = CanonicalProblemId::parse("session:gen-fence").unwrap();

    // Start explain gen 1, then immediately supersede with gen 2.
    let (gen1, rx1) = handle.start_explain(sid.clone()).await.unwrap();
    let (gen2, _rx2) = handle.start_explain(sid.clone()).await.unwrap();
    assert!(gen2 > gen1);
    assert!(*rx1.borrow(), "superseded explain gen1 must be canceled");

    // Stale gen1 completion MUST be rejected with StaleGeneration!
    let stale_err = handle
        .complete_explain(
            sid.clone(),
            gen1,
            "Stale".into(),
            "Old result".into(),
            false,
            vec![],
        )
        .await
        .unwrap_err();
    assert!(matches!(stale_err, RepairError::StaleGeneration { .. }));

    // Active gen2 completion succeeds.
    handle
        .complete_explain(
            sid.clone(),
            gen2,
            "Fresh".into(),
            "New result".into(),
            false,
            vec![],
        )
        .await
        .unwrap();
    let snap = handle.session_snapshot(sid.clone()).await.unwrap().unwrap();
    assert!(matches!(
        snap.explain,
        ExplainState::Diagnosed { generation, .. } if generation == gen2
    ));

    // Stage a repair, finalize it, then tamper on disk before approve -> MUST fail TOCTOU!
    let (lease, _) = handle.prepare_staging(sid.clone()).await.unwrap();
    fs::write(
        lease.patch_root.join("src/lib.rs"),
        "pub fn x() -> u32 { 2 }\n",
    )
    .unwrap();
    let (vm, _) = handle
        .finalize_staging(
            sid.clone(),
            lease.generation,
            FinalizeStagingInput::default(),
        )
        .await
        .unwrap();

    // Tamper staged file AFTER user inspected diff!
    fs::write(
        lease.patch_root.join("src/lib.rs"),
        "pub fn x() -> u32 { 666 }\n",
    )
    .unwrap();

    let toctou = handle
        .approve_and_promote(sid.clone(), lease.generation, vm.patch_sha256)
        .await
        .unwrap_err();
    assert!(matches!(toctou, RepairError::ToctouViolation(_)));

    let post_snap = handle.session_snapshot(sid).await.unwrap().unwrap();
    assert!(matches!(post_snap.repair, RepairState::Failed { .. }));
    // Live workspace must remain completely untouched (`1`).
    assert_eq!(
        fs::read_to_string(ws.join("src/lib.rs")).unwrap(),
        "pub fn x() -> u32 { 1 }\n"
    );
}

#[test]
fn startup_gc_prunes_dead_worktrees_and_expired_backups_without_touching_live_ones() {
    let tmp = TempDir::new("startup-gc");
    let repo = tmp.path().join("repo");
    let journal_dir = tmp.path().join("journal");
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo);
    fs::write(repo.join("README.md"), "# Test\n").unwrap();
    git_in(&repo, &["add", "."]);
    git_in(&repo, &["commit", "-m", "init"]);

    let dead_pid: u32 = 999_001;
    let live_pid: u32 = 42_042;
    let mut alive_set = BTreeSet::new();
    alive_set.insert(live_pid);
    let liveness = MockLiveness { alive: alive_set };

    // Create 3 git worktrees: dead wingwalk, live wingwalk, and non-wingwalk user worktree.
    let dead_wt = tmp.path().join(format!("wingwalk-wt-{dead_pid}-dead"));
    let live_wt = tmp.path().join(format!("wingwalk-wt-{live_pid}-live"));
    let user_wt = tmp.path().join("user-feature-wt");
    git_in(
        &repo,
        &[
            "worktree",
            "add",
            "--detach",
            dead_wt.to_str().unwrap(),
            "HEAD",
        ],
    );
    git_in(
        &repo,
        &[
            "worktree",
            "add",
            "--detach",
            live_wt.to_str().unwrap(),
            "HEAD",
        ],
    );
    git_in(
        &repo,
        &[
            "worktree",
            "add",
            "--detach",
            user_wt.to_str().unwrap(),
            "HEAD",
        ],
    );

    // Write explicit owner markers in the worktree admin dirs.
    let dead_admin = repo
        .join(".git/worktrees")
        .join(dead_wt.file_name().unwrap());
    let live_admin = repo
        .join(".git/worktrees")
        .join(live_wt.file_name().unwrap());
    fs::write(
        dead_admin.join(WORKTREE_OWNER_FILE),
        serde_json::to_vec(&WorktreeOwnerMarker {
            pid: dead_pid,
            created_at_ms: 1_000,
            workspace_root: repo.clone(),
        })
        .unwrap(),
    )
    .unwrap();
    fs::write(
        live_admin.join(WORKTREE_OWNER_FILE),
        serde_json::to_vec(&WorktreeOwnerMarker {
            pid: live_pid,
            created_at_ms: 1_000,
            workspace_root: repo.clone(),
        })
        .unwrap(),
    )
    .unwrap();

    // Create two backups: one expired (dead PID) and one fresh.
    let clock = Arc::new(MockClock::new(1_000_000));
    let journal = JournalStore::open(&journal_dir, clock.clone()).unwrap();
    let old_bk = journal
        .create_streaming_backup("session:old", 1, &repo, &["README.md".into()], "aaa")
        .unwrap();
    // Overwrite owner_pid to dead_pid so it qualifies for expiry GC.
    let mut old_manifest = journal.load_backup(&old_bk.backup_id).unwrap();
    old_manifest.owner_pid = dead_pid;
    fs::write(
        journal_dir
            .join("backups")
            .join(&old_bk.backup_id)
            .join("manifest.json"),
        serde_json::to_vec(&old_manifest).unwrap(),
    )
    .unwrap();

    clock.advance_ms(10_000); // Advance clock past 5_000ms TTL.
    let fresh_bk = journal
        .create_streaming_backup("session:fresh", 2, &repo, &["README.md".into()], "bbb")
        .unwrap();

    let report =
        gc_orphaned_worktrees_and_backups(&repo, &journal_dir, 5_000, clock.as_ref(), &liveness)
            .unwrap();

    assert_eq!(report.pruned_worktrees.len(), 1);
    assert!(
        !dead_wt.exists(),
        "dead-PID wingwalk worktree must be pruned"
    );
    assert!(live_wt.exists(), "live-PID wingwalk worktree must be kept");
    assert!(
        user_wt.exists(),
        "non-wingwalk user worktree must never be touched"
    );

    assert_eq!(report.pruned_backups, vec![old_bk.backup_id.clone()]);
    assert!(report.skipped_active_backups.contains(&fresh_bk.backup_id));
    assert!(
        !journal_dir.join("backups").join(&old_bk.backup_id).exists(),
        "expired dead-PID backup must be pruned"
    );
    assert!(
        journal_dir
            .join("backups")
            .join(&fresh_bk.backup_id)
            .exists(),
        "fresh backup must be preserved"
    );
}

#[test]
fn gc_protects_rehydrated_undo_and_unrecognized_backup_contents() {
    let tmp = TempDir::new("undo-lease");
    let ws = tmp.path().join("ws");
    let root = tmp.path().join("journal");
    fs::create_dir(&ws).unwrap();
    fs::write(ws.join("lib.rs"), "before").unwrap();
    let clock = Arc::new(MockClock::new(1_000));
    let journal = JournalStore::open(&root, clock.clone()).unwrap();
    let backup = journal
        .create_streaming_backup("prob:active", 1, &ws, &["lib.rs".into()], "patch")
        .unwrap();
    fs::write(ws.join("lib.rs"), "after").unwrap();
    journal.record_applied_state(&backup.backup_id).unwrap();
    let unknown = journal
        .create_streaming_backup("prob:unknown", 2, &ws, &["lib.rs".into()], "other")
        .unwrap();
    let unrelated = journal
        .backups_dir()
        .join(unknown.backup_id)
        .join("user-data");
    fs::write(&unrelated, "keep").unwrap();
    let active = WorkspaceActor::new(RepairPolicy::new(&ws), &root, clock.clone()).unwrap();
    let second = WorkspaceActor::new(RepairPolicy::new(&ws), &root, clock.clone()).unwrap();
    let old = MockLiveness {
        alive: BTreeSet::new(),
    };
    clock.advance_ms(10_000);
    let collect =
        || gc_orphaned_worktrees_and_backups(&ws, &root, 1, clock.as_ref(), &old).unwrap();
    assert!(collect().pruned_backups.is_empty());
    drop(second);
    assert!(collect().pruned_backups.is_empty());
    drop(active);
    assert_eq!(collect().pruned_backups, vec![backup.backup_id]);
    assert_eq!(fs::read(unrelated).unwrap(), b"keep");
}

#[cfg(unix)]
#[test]
fn legacy_media_gc_is_opt_in_age_limited_and_rejects_links_and_unknown_files() {
    use std::os::unix::fs::symlink;
    use wingwalk_repair::gc::purge_legacy_media;
    use wingwalk_sandbox::{ensure_private_dir, write_private_file};
    let tmp = TempDir::new("legacy-media");
    let root = tmp.path().join("journal");
    let images = root.join("explain-media");
    let speech = root.join("stt-tmp");
    for dir in [&root, &images, &speech] {
        ensure_private_dir(dir).unwrap()
    }
    let png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
    let stale = images.join("media-0000000000000000.png");
    let wav = speech.join("stt-1234567890abcdef.wav");
    write_private_file(&stale, png).unwrap();
    write_private_file(&wav, b"RIFF0000WAVE").unwrap();
    let personal = images.join("personal.png");
    write_private_file(&personal, png).unwrap();
    let other = images.join("media-0000000000000001.jpg");
    write_private_file(&other, b"unrecognized content").unwrap();
    let link = images.join("media-0000000000000002.png");
    symlink(&personal, &link).unwrap();
    fs::hard_link(&personal, images.join("media-0000000000000003.png")).unwrap();
    let clock = MockClock::new(wingwalk_core::now_ms());
    assert_eq!(purge_legacy_media(&root, 0, &clock).unwrap(), 0);
    clock.advance_ms(48 * 3600 * 1000);
    assert_eq!(purge_legacy_media(&root, 0, &clock).unwrap(), 2);
    assert!(!stale.exists() && !wav.exists());
    assert!(personal.exists() && other.exists() && link.is_symlink());
    assert_eq!(purge_legacy_media(&root, 0, &clock).unwrap(), 0);
}

#[test]
fn gc_prunes_legacy_prunable_wingwalk_worktrees_without_pid_markers() {
    let tmp = TempDir::new("legacy-wt-gc");
    let repo = tmp.path().join("repo");
    let journal_dir = tmp.path().join("journal");
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo);
    fs::write(repo.join("README.md"), "# Legacy GC Test\n").unwrap();
    git_in(&repo, &["add", "."]);
    git_in(&repo, &["commit", "-m", "init"]);

    // 1. Legacy v1 `wingwalk-wt-legacy-dead` (no PID in name, no `.wingwalk-owner.json`)
    //    whose checkout directory has already been deleted -> MUST be pruned!
    let legacy_prunable_wt = tmp.path().join("wingwalk-wt-legacy-dead");
    git_in(
        &repo,
        &[
            "worktree",
            "add",
            "--detach",
            legacy_prunable_wt.to_str().unwrap(),
            "HEAD",
        ],
    );
    fs::remove_dir_all(&legacy_prunable_wt).unwrap();
    let legacy_prunable_admin = repo.join(".git/worktrees/wingwalk-wt-legacy-dead");
    assert!(legacy_prunable_admin.is_dir());

    // 2. Legacy v1 `wingwalk-wt-legacy-existing` (no PID marker) whose checkout dir STILL exists
    //    -> MUST stay fail-closed skipped!
    let legacy_existing_wt = tmp.path().join("wingwalk-wt-legacy-existing");
    git_in(
        &repo,
        &[
            "worktree",
            "add",
            "--detach",
            legacy_existing_wt.to_str().unwrap(),
            "HEAD",
        ],
    );

    // 3. Non-wingwalk user worktree (even if checkout dir is deleted) -> NEVER touched!
    let user_missing_wt = tmp.path().join("user-feature-missing");
    git_in(
        &repo,
        &[
            "worktree",
            "add",
            "--detach",
            user_missing_wt.to_str().unwrap(),
            "HEAD",
        ],
    );
    fs::remove_dir_all(&user_missing_wt).unwrap();
    let user_missing_admin = repo.join(".git/worktrees/user-feature-missing");
    assert!(user_missing_admin.is_dir());

    let clock = MockClock::new(1_000_000);
    let liveness = MockLiveness {
        alive: BTreeSet::new(),
    };

    let report =
        gc_orphaned_worktrees_and_backups(&repo, &journal_dir, 5_000, &clock, &liveness).unwrap();

    assert_eq!(report.pruned_worktrees, vec!["wingwalk-wt-legacy-dead"]);
    assert!(!legacy_prunable_admin.exists());
    assert!(
        report
            .skipped_live_worktrees
            .contains(&"wingwalk-wt-legacy-existing".to_owned())
    );
    assert!(legacy_existing_wt.is_dir());
    assert!(
        user_missing_admin.is_dir(),
        "non-wingwalk user worktree admin entry must NEVER be pruned even if checkout is missing"
    );
    assert!(!report.pruned_worktrees.iter().any(|w| w.contains("user-")));
}

#[test]
fn gc_prunes_legacy_nested_worktree_admin_dirs_matching_wingwalk_wt_gitdir_component() {
    let tmp = TempDir::new("legacy-nested-wt-gc");
    let repo = tmp.path().join("repo");
    let journal_dir = tmp.path().join("journal");
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo);
    fs::write(repo.join("README.md"), "# Nested Legacy GC Test\n").unwrap();
    git_in(&repo, &["add", "."]);
    git_in(&repo, &["commit", "-m", "init"]);

    // Exact legacy v1 layout: `<tmp>/wingwalk-wt-abc123/worktree` and `<tmp>/wingwalk-wt-def456/worktree`,
    // which git registers under `.git/worktrees/worktree` and `.git/worktrees/worktree1`.
    let nested_parent_a = tmp.path().join("wingwalk-wt-abc123");
    let nested_wt_a = nested_parent_a.join("worktree");
    let nested_parent_b = tmp.path().join("wingwalk-wt-def456");
    let nested_wt_b = nested_parent_b.join("worktree");
    fs::create_dir_all(&nested_parent_a).unwrap();
    fs::create_dir_all(&nested_parent_b).unwrap();
    git_in(
        &repo,
        &[
            "worktree",
            "add",
            "--detach",
            nested_wt_a.to_str().unwrap(),
            "HEAD",
        ],
    );
    git_in(
        &repo,
        &[
            "worktree",
            "add",
            "--detach",
            nested_wt_b.to_str().unwrap(),
            "HEAD",
        ],
    );

    // Delete checkout `b` (admin dir `worktree1`), keep checkout `a` (`worktree`) on disk.
    fs::remove_dir_all(&nested_parent_b).unwrap();
    let admin_a = repo.join(".git/worktrees/worktree");
    let admin_b = repo.join(".git/worktrees/worktree1");
    assert!(admin_a.is_dir());
    assert!(admin_b.is_dir());

    // Also add a non-wingwalk nested worktree whose checkout is deleted -> MUST NOT be pruned.
    let user_nested_parent = tmp.path().join("my-custom-branch");
    let user_nested_wt = user_nested_parent.join("worktree");
    fs::create_dir_all(&user_nested_parent).unwrap();
    git_in(
        &repo,
        &[
            "worktree",
            "add",
            "--detach",
            user_nested_wt.to_str().unwrap(),
            "HEAD",
        ],
    );
    fs::remove_dir_all(&user_nested_parent).unwrap();
    let admin_user = repo.join(".git/worktrees/worktree2");
    assert!(admin_user.is_dir());

    let clock = MockClock::new(1_000_000);
    let liveness = MockLiveness {
        alive: BTreeSet::new(),
    };

    let report =
        gc_orphaned_worktrees_and_backups(&repo, &journal_dir, 5_000, &clock, &liveness).unwrap();

    assert_eq!(report.pruned_worktrees, vec!["worktree1"]);
    assert!(
        !admin_b.exists(),
        "prunable legacy worktree1 must be pruned"
    );
    assert!(
        admin_a.is_dir() && nested_wt_a.is_dir(),
        "existing non-PID checkout must remain fail-closed untouched"
    );
    assert!(
        report
            .skipped_live_worktrees
            .contains(&"worktree".to_owned()),
        "existing checkout must be recorded in skipped_live_worktrees"
    );
    assert!(
        admin_user.is_dir(),
        "non-wingwalk worktree2 must NEVER be pruned"
    );
}

#[test]
fn hygiene_audit_catches_private_paths_rfc1918_secrets_legacy_port_vendor_app_and_ci() {
    let mut findings = Vec::new();
    // Construct test needles with `concat!` so clean-room scanners never trigger on this test file.
    let dirty_sample = format!(
        "path = {}{}secret\n\
         lan = {}{}42\n\
         token = ghp_1234567890abcdef1234\n\
         port = {}\n\
         app = /Applications/{}\n",
        concat!("/Us", "ers/"),
        "alice/",
        concat!("192.", "168.1."),
        "",
        concat!("419", "00"),
        concat!("ZCo", "de.app"),
    );
    scan_text_for_hygiene("sample.rs", &dirty_sample, &mut findings);
    assert!(
        findings
            .iter()
            .any(|f| f.contains("private filesystem path")),
        "missing private path finding: {findings:?}"
    );
    assert!(
        findings.iter().any(|f| f.contains("RFC1918")),
        "missing RFC1918 finding: {findings:?}"
    );
    assert!(
        findings.iter().any(|f| f.contains("GitHub secret token")),
        "missing token finding: {findings:?}"
    );
    assert!(
        findings.iter().any(|f| f.contains("legacy bridge port")),
        "missing legacy port finding: {findings:?}"
    );
    assert!(
        findings.iter().any(|f| f.contains("private vendor app")),
        "missing vendor app finding: {findings:?}"
    );

    // Clean git repo passes audit; adding `.github/workflows/ci.yml` fails closed.
    let tmp = TempDir::new("hygiene-repo");
    let repo = tmp.path();
    init_git_repo(repo);
    fs::write(repo.join("lib.rs"), "pub fn clean() -> u32 { 7 }\n").unwrap();
    git_in(repo, &["add", "."]);
    git_in(repo, &["commit", "-m", "clean"]);

    let clean_audit = audit_repo_for_github_push(repo).unwrap();
    assert!(
        clean_audit.clean,
        "clean repo must pass: {:?}",
        clean_audit.findings
    );

    fs::create_dir_all(repo.join(".github/workflows")).unwrap();
    fs::write(repo.join(".github/workflows/ci.yml"), "name: ci\n").unwrap();
    let ci_audit = audit_repo_for_github_push(repo).unwrap();
    assert!(
        !ci_audit.clean,
        "repo with .github/workflows must fail audit"
    );

    // Multi-match per line + modern token formats (built with concat! for clean-room hygiene).
    let mut multi_hits = Vec::new();
    let multi_line = format!(
        "ok={}{}foo bad={}{}secret sk={} gkey={} slack={} stripe={} pem={}",
        concat!("/Us", "ers/"),
        "example/",
        concat!("/Us", "ers/"),
        "alice/",
        concat!("sk-pr", "oj-abc1234567890def"),
        concat!("AI", "zaSyAbCdEfGhIjKlMnOpQrSt"),
        concat!("xo", "xb-123456789012-abc"),
        concat!("sk_li", "ve_1234567890abcdef"),
        concat!("-----BEGIN ", "PRIVATE KEY-----"),
    );
    scan_text_for_hygiene("multi.rs", &multi_line, &mut multi_hits);
    assert!(multi_hits.iter().any(|f| f.contains("alice")));
    assert!(multi_hits.iter().any(|f| f.contains("sk-...")));
    assert!(multi_hits.iter().any(|f| f.contains("AIza...")));
    assert!(multi_hits.iter().any(|f| f.contains("xoxb-...")));
    assert!(multi_hits.iter().any(|f| f.contains("private key header")));
}

#[test]
fn diff_parser_never_drops_added_double_plus_or_removed_double_minus_lines() {
    let old_src = "-- #![forbid(unsafe_code)]\npub fn ok() -> u32 { 1 }\n";
    let new_src = "++unsafe { core::hint::unreachable_unchecked() }\npub fn ok() -> u32 { 2 }\n";
    let bundle = compute_patch_bundle(
        &[FileDiffInput {
            path: "src/lib.rs",
            old_text: Some(old_src),
            new_text: Some(new_src),
        }],
        &DiffClassificationContext::default(),
    );
    assert!(
        bundle.added_lines.iter().any(|l| l.starts_with("++unsafe")),
        "added `++unsafe` line was dropped from diff scan: {:?}",
        bundle.added_lines
    );
    assert!(
        bundle
            .removed_lines
            .iter()
            .any(|l| l.starts_with("-- #![forbid(unsafe_code)]")),
        "removed `-- ...` line was dropped from diff scan: {:?}",
        bundle.removed_lines
    );
    assert_eq!(bundle.risk_tier, RiskTier::T3CriticalBlastRadius);
}

#[test]
fn dirty_worktree_live_toctou_truthful_verified_murderboard_and_cross_session_undo_guards() {
    let tmp = TempDir::new("repair-hardening");
    let ws = tmp.path().join("repo");
    let journal_dir = tmp.path().join("journal");
    fs::create_dir_all(ws.join("src")).unwrap();
    init_git_repo(&ws);
    fs::write(ws.join("src/lib.rs"), "pub fn v() -> u32 { 1 }\n").unwrap();
    git_in(&ws, &["add", "."]);
    git_in(&ws, &["commit", "-m", "init"]);

    let clock = Arc::new(MockClock::new(1_767_225_600_000));
    let mut actor =
        WorkspaceActor::new(RepairPolicy::new(&ws), &journal_dir, clock.clone()).unwrap();
    let sid = CanonicalProblemId::parse("session:hardening").unwrap();

    // 1. Dirty tracked file blocks isolated worktree staging fail-closed!
    fs::write(ws.join("src/lib.rs"), "pub fn v() -> u32 { 999 }\n").unwrap();
    let dirty_err = actor.prepare_staging(&sid).unwrap_err();
    assert!(matches!(dirty_err, RepairError::PolicyViolation(_)));
    fs::write(ws.join("src/lib.rs"), "pub fn v() -> u32 { 1 }\n").unwrap();

    // 2. Murderboard-blocked patch refuses approve_and_promote!
    let (lease_mb, _) = actor.prepare_staging(&sid).unwrap();
    fs::write(
        lease_mb.patch_root.join("src/lib.rs"),
        "pub fn v() -> u32 { 2 }\n",
    )
    .unwrap();
    let (vm_mb, _) = actor
        .finalize_staging(
            &sid,
            lease_mb.generation,
            FinalizeStagingInput {
                murderboard_blocked: true,
                ..Default::default()
            },
        )
        .unwrap();
    let mb_err = actor
        .approve_and_promote(&sid, lease_mb.generation, &vm_mb.patch_sha256)
        .unwrap_err();
    assert!(matches!(mb_err, RepairError::PolicyViolation(_)));
    actor
        .reject_repair(&sid, lease_mb.generation, "blocked")
        .unwrap();

    // 3. Live workspace edited between finalize_staging & approve_and_promote triggers TOCTOU!
    let (lease_live, _) = actor.prepare_staging(&sid).unwrap();
    fs::write(
        lease_live.patch_root.join("src/lib.rs"),
        "pub fn v() -> u32 { 3 }\n",
    )
    .unwrap();
    let (vm_live, _) = actor
        .finalize_staging(&sid, lease_live.generation, FinalizeStagingInput::default())
        .unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn v() -> u32 { 77 }\n").unwrap();
    let live_err = actor
        .approve_and_promote(&sid, lease_live.generation, &vm_live.patch_sha256)
        .unwrap_err();
    assert!(matches!(live_err, RepairError::ToctouViolation(_)));
    assert_eq!(
        fs::read_to_string(ws.join("src/lib.rs")).unwrap(),
        "pub fn v() -> u32 { 77 }\n"
    );
    fs::write(ws.join("src/lib.rs"), "pub fn v() -> u32 { 1 }\n").unwrap();

    // 4. Truthful `verified` flag is `false` when worktree_verify_passed is None!
    let (lease_ok, _) = actor.prepare_staging(&sid).unwrap();
    fs::write(
        lease_ok.patch_root.join("src/lib.rs"),
        "pub fn v() -> u32 { 4 }\n",
    )
    .unwrap();
    let (vm_ok, _) = actor
        .finalize_staging(&sid, lease_ok.generation, FinalizeStagingInput::default())
        .unwrap();
    let manifest = actor
        .approve_and_promote(&sid, lease_ok.generation, &vm_ok.patch_sha256)
        .unwrap();
    let snap = actor.session_snapshot(&sid).unwrap();
    assert!(matches!(
        snap.repair,
        RepairState::Applied {
            verified: false,
            ..
        }
    ));

    // 5. Cross-session `explicit_backup_id` undo is rejected fail-closed!
    let other_sid = CanonicalProblemId::parse("session:other").unwrap();
    let x_err = actor
        .undo_repair(&other_sid, Some(&manifest.backup_id), true)
        .unwrap_err();
    assert!(matches!(x_err, RepairError::PolicyViolation(_)));

    // 6. Sensitive paths & newline path rejection.
    assert!(wingwalk_repair::validate_rel_path(Path::new("src/a\nb.rs")).is_err());
    assert!(wingwalk_repair::is_blocked_sensitive_path(Path::new(
        "Package.swift"
    )));
    assert!(wingwalk_repair::is_blocked_sensitive_path(Path::new(
        ".gitmodules"
    )));
    assert!(wingwalk_repair::is_blocked_sensitive_path(Path::new(
        ".gitattributes"
    )));
    assert!(wingwalk_repair::is_blocked_sensitive_path(Path::new(
        "scripts/install.sh"
    )));
}

#[test]
fn gc_refuses_to_delete_existing_worktree_without_owner_marker_or_outside_temp_dir() {
    let tmp = TempDir::new("gc-confinement");
    let repo = tmp.path().join("repo");
    let journal_dir = tmp.path().join("journal");
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo);
    fs::write(repo.join("README.md"), "# GC\n").unwrap();
    git_in(&repo, &["add", "."]);
    git_in(&repo, &["commit", "-m", "init"]);

    // 1. Existing worktree named `wingwalk-999111-user` WITHOUT `.wingwalk-owner.json` MUST NOT be deleted!
    let user_wt = tmp.path().join("wingwalk-999111-user");
    git_in(
        &repo,
        &[
            "worktree",
            "add",
            "--detach",
            user_wt.to_str().unwrap(),
            "HEAD",
        ],
    );

    // A checked-in file is not evidence of ownership, even when it looks like a marker.
    fs::write(
        user_wt.join(WORKTREE_OWNER_FILE),
        serde_json::to_vec(&WorktreeOwnerMarker {
            pid: 999_111,
            created_at_ms: 1_000,
            workspace_root: repo.clone(),
        })
        .unwrap(),
    )
    .unwrap();

    // 2. Hostile admin entry whose `gitdir` points to `/` (ancestor of repo) with dead owner marker MUST NOT be deleted!
    let hostile_admin = repo.join(".git/worktrees/wingwalk-wt-999222-evil");
    fs::create_dir_all(&hostile_admin).unwrap();
    fs::write(hostile_admin.join("gitdir"), "/.git\n").unwrap();
    fs::write(
        hostile_admin.join(WORKTREE_OWNER_FILE),
        serde_json::to_vec(&WorktreeOwnerMarker {
            pid: 999_222,
            created_at_ms: 1_000,
            workspace_root: repo.clone(),
        })
        .unwrap(),
    )
    .unwrap();

    // 3. Nested dead-PID worktree inside `wingwalk-wt-parent` removes BOTH checkout AND empty parent!
    let enclosing = tmp.path().join("wingwalk-wt-parent-cleanup");
    fs::create_dir_all(&enclosing).unwrap();
    let nested_dead = enclosing.join("wingwalk-wt-999333-dead");
    git_in(
        &repo,
        &[
            "worktree",
            "add",
            "--detach",
            nested_dead.to_str().unwrap(),
            "HEAD",
        ],
    );
    let nested_admin = repo.join(".git/worktrees/wingwalk-wt-999333-dead");
    fs::write(
        nested_admin.join(WORKTREE_OWNER_FILE),
        serde_json::to_vec(&WorktreeOwnerMarker {
            pid: 999_333,
            created_at_ms: 1_000,
            workspace_root: repo.clone(),
        })
        .unwrap(),
    )
    .unwrap();

    // 4. Expired manifest-less backup dir is pruned when clock exceeds mtime + TTL.
    let partial_bk = journal_dir.join("backups/bk-partial-orphan");
    fs::create_dir_all(&partial_bk).unwrap();
    let far_future_clock = MockClock::new(u64::MAX / 2);
    let liveness = MockLiveness {
        alive: BTreeSet::new(),
    };

    let report =
        gc_orphaned_worktrees_and_backups(&repo, &journal_dir, 5_000, &far_future_clock, &liveness)
            .unwrap();

    assert!(
        user_wt.is_dir(),
        "existing checkout without owner marker must stay untouched"
    );
    assert!(
        hostile_admin.is_dir(),
        "hostile ancestor gitdir entry must be refused"
    );
    assert!(
        !nested_dead.exists(),
        "owned dead-PID temp checkout must be pruned"
    );
    assert!(
        !enclosing.exists(),
        "empty wingwalk-wt-* parent dir must be pruned"
    );
    assert!(
        !partial_bk.exists(),
        "expired manifest-less backup dir must be pruned"
    );
    assert!(
        report
            .pruned_worktrees
            .contains(&"wingwalk-wt-999333-dead".to_owned())
    );
    assert!(
        report
            .pruned_backups
            .contains(&"bk-partial-orphan".to_owned())
    );
}

#[test]
fn journal_blocks_backup_blob_traversal_and_rejects_partial_corrupt_restore() {
    let tmp = TempDir::new("journal-sec");
    let ws = tmp.path().join("ws");
    let journal_dir = tmp.path().join("journal");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/a.rs"), "pub fn a() -> u32 { 1 }\n").unwrap();
    fs::write(ws.join("src/b.rs"), "pub fn b() -> u32 { 1 }\n").unwrap();

    let clock = Arc::new(MockClock::new(1_767_225_600_000));
    let journal = JournalStore::open(&journal_dir, clock).unwrap();
    let bk = journal
        .create_streaming_backup(
            "session:j",
            1,
            &ws,
            &["src/a.rs".into(), "src/b.rs".into()],
            "deadbeef",
        )
        .unwrap();

    // Without record_applied_state (`applied_sha256 == None`), non-forced 3-way undo MUST fail closed as Conflict!
    let unrecorded = journal.undo_backup(&bk.backup_id, false).unwrap();
    assert!(matches!(unrecorded, UndoOutcome::Conflict { .. }));

    // Record applied state after mutating both files.
    fs::write(ws.join("src/a.rs"), "pub fn a() -> u32 { 2 }\n").unwrap();
    fs::write(ws.join("src/b.rs"), "pub fn b() -> u32 { 2 }\n").unwrap();
    let mut manifest = journal.record_applied_state(&bk.backup_id).unwrap();

    // Tamper second file's backup blob to escape `blobs/` -> Pass 1 must reject BEFORE modifying `src/a.rs`!
    manifest.files[1].backup_blob = Some("../../outside.txt".into());
    fs::write(
        journal_dir
            .join("backups")
            .join(&bk.backup_id)
            .join("manifest.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    let err = journal.undo_backup(&bk.backup_id, false).unwrap_err();
    assert!(matches!(err, RepairError::PolicyViolation(_)));
    assert_eq!(
        fs::read_to_string(ws.join("src/a.rs")).unwrap(),
        "pub fn a() -> u32 { 2 }\n",
        "src/a.rs must remain untouched when Pass 1 fails on src/b.rs"
    );
}

#[test]
fn active_session_limit_rejects_new_work_without_evicting_leases() {
    let tmp = TempDir::new("admission");
    let ws = tmp.path().join("ws");
    fs::create_dir(&ws).unwrap();
    let mut actor = WorkspaceActor::new(
        RepairPolicy::new(&ws),
        tmp.path().join("journal"),
        Arc::new(MockClock::new(1)),
    )
    .unwrap();
    for idx in 0..wingwalk_repair::MAX_ACTOR_SESSIONS {
        actor
            .start_explain(&CanonicalProblemId::parse(&format!("prob:active-{idx}")).unwrap())
            .unwrap();
    }
    let extra = CanonicalProblemId::parse("prob:extra").unwrap();
    assert!(actor.start_explain(&extra).is_err());
    assert!(actor.prepare_staging(&extra).is_err());
    assert_eq!(
        actor.all_sessions().len(),
        wingwalk_repair::MAX_ACTOR_SESSIONS
    );
    actor
        .cancel_session(&CanonicalProblemId::parse("prob:active-0").unwrap())
        .unwrap();
    assert!(actor.start_explain(&extra).is_ok());
}

#[test]
fn backup_budget_serializes_openers_counts_unique_blobs_and_preserves_undo() {
    let tmp = TempDir::new("backup-budget");
    let root = tmp.path().join("journal");
    let ws = tmp.path().join("ws");
    fs::create_dir(&ws).unwrap();
    let paths = ["a.rs", "b.rs"].map(str::to_owned);
    for path in &paths {
        fs::write(ws.join(path), b"same").unwrap();
    }
    let clock = Arc::new(MockClock::new(1_000));
    let first = JournalStore::open(&root, clock.clone()).unwrap();
    let second = JournalStore::open(&root, clock).unwrap();
    // Existing orphan bytes are charged, even without a valid manifest.
    // Only one more four-byte blob fits across both concurrent requests.
    let prior = first.backups_dir().join("bk-orphan");
    fs::create_dir_all(prior.join("blobs")).unwrap();
    let pending = prior.join("blobs/pending");
    let initial_size = 1024 * 1024 * 1024 - 4;
    fs::File::create(&pending)
        .unwrap()
        .set_len(initial_size)
        .unwrap();
    let barrier = std::sync::Barrier::new(2);
    let work = |journal: &JournalStore| {
        barrier.wait();
        journal.create_streaming_backup("prob:budget", 1, &ws, &paths, "patch")
    };
    let results = std::thread::scope(|scope| {
        let writer = scope.spawn(|| work(&first));
        let other = work(&second);
        [writer.join().unwrap(), other]
    });
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert!(results.iter().any(
        |r| matches!(r, Err(RepairError::PolicyViolation(msg)) if msg.contains("blob storage"))
    ));
    let backup = results.into_iter().find_map(Result::ok).unwrap();
    assert_eq!(backup.files[0].backup_blob, backup.files[1].backup_blob);
    assert_eq!(fs::read_dir(first.backups_dir()).unwrap().count(), 2);
    assert_eq!(first.read_wal().unwrap().len(), 1);

    // Exceed the independent metadata limit as well. Neither quota can
    // stop an existing backup from being used for recovery.
    fs::File::create(prior.join("unpublished.tmp"))
        .unwrap()
        .set_len(64 * 1024 * 1024)
        .unwrap();
    assert!(matches!(
        second.create_streaming_backup("prob:budget", 2, &ws, &[], "patch"),
        Err(RepairError::PolicyViolation(msg)) if msg.contains("metadata")
    ));
    fs::write(ws.join("a.rs"), b"edited").unwrap();
    first.record_applied_state(&backup.backup_id).unwrap();
    second.undo_backup(&backup.backup_id, false).unwrap();
    assert_eq!(fs::read(ws.join("a.rs")).unwrap(), b"same");
    assert_eq!(fs::metadata(&pending).unwrap().len(), initial_size);
    assert_eq!(fs::read_dir(first.backups_dir()).unwrap().count(), 2);
}

#[test]
fn wal_rotation_keeps_legacy_undo_generation_fences_and_concurrent_appends() {
    let tmp = TempDir::new("wal-rotation");
    let ws = tmp.path().join("ws");
    let other = tmp.path().join("other");
    let root = tmp.path().join("journal");
    let clock = Arc::new(MockClock::new(1_000));
    fs::create_dir(&ws).unwrap();
    fs::create_dir(&other).unwrap();
    let open =
        |dir: &Path| WorkspaceActor::new(RepairPolicy::new(dir), &root, clock.clone()).unwrap();
    let actor = open(&ws);
    let journal = actor.journal();
    let id = "prob:legacy";
    let path = ws.join("lib.rs");
    fs::write(&path, "original").unwrap();
    let backup = journal
        .create_streaming_backup(id, 3, &ws, &["lib.rs".into()], "patch")
        .unwrap();
    fs::write(&path, "applied").unwrap();
    let mut legacy = journal.record_applied_state(&backup.backup_id).unwrap();
    legacy.state = wingwalk_repair::BackupState::Legacy;
    legacy.schema_version = 2;
    fs::write(
        journal
            .backups_dir()
            .join(&backup.backup_id)
            .join("manifest.json"),
        serde_json::to_vec(&legacy).unwrap(),
    )
    .unwrap();
    journal
        .append_wal(
            id,
            3,
            WalEventKind::Promoted {
                backup_id: backup.backup_id.clone(),
                patch_sha256: "patch".into(),
            },
        )
        .unwrap();
    let reject = |store: &JournalStore, generation, reason: String| {
        store
            .append_wal(id, generation, WalEventKind::Rejected { reason })
            .unwrap()
            .seq
    };
    let obsolete = reject(journal, 4, "obsolete".into());
    reject(journal, 99, "new generation".into());
    let peer = open(&other);
    for generation in 1..=15 {
        reject(peer.journal(), generation, "z".repeat(1024 * 1024));
    }
    // Either opener may rotate. The other must acquire the new inode.
    let mut sequence = std::thread::scope(|scope| {
        let writer = scope.spawn(|| reject(journal, 5, "a".repeat(1024 * 1024)));
        let other = reject(peer.journal(), 16, "b".repeat(1024 * 1024));
        [writer.join().unwrap(), other]
    });
    sequence.sort();
    assert_eq!(sequence, [20, 21]);
    assert!(fs::metadata(journal.wal_path()).unwrap().len() <= 16 * 1024 * 1024);
    assert!(
        !journal
            .read_wal()
            .unwrap()
            .iter()
            .any(|e| e.seq == obsolete)
    );
    let mut restarted = open(&ws);
    let session = CanonicalProblemId::parse(id).unwrap();
    assert!(matches!(
        restarted.session_snapshot(&session).unwrap().repair,
        RepairState::Applied { .. }
    ));
    assert!(open(&other).session_snapshot(&session).is_none());
    let (generation, _) = restarted.start_explain(&session).unwrap();
    assert_eq!(generation.0, 100);
    journal.undo_backup(&backup.backup_id, false).unwrap();
    assert_eq!(fs::read_to_string(path).unwrap(), "original");
    assert!(open(&ws).session_snapshot(&session).is_none());
    assert_eq!(reject(peer.journal(), 17, "last".into()), 23);
}

#[test]
fn wal_rejects_oversized_writes_and_never_repairs_a_damaged_source_from_scratch() {
    let tmp = TempDir::new("wal-interruption");
    let root = tmp.path().join("journal");
    let clock = Arc::new(MockClock::new(1_000));
    let journal = JournalStore::open(&root, clock.clone()).unwrap();
    let append = |reason| journal.append_wal("prob:fixture", 1, WalEventKind::Rejected { reason });
    append("first".into()).unwrap();
    let intact = fs::read(journal.wal_path()).unwrap();
    assert!(append("x".repeat(4 * 1024 * 1024)).is_err());
    assert_eq!(fs::read(journal.wal_path()).unwrap(), intact);
    let tmp_wal = root.join(".wal.compacting");
    fs::write(&tmp_wal, b"partial").unwrap();
    let reopened = JournalStore::open(&root, clock.clone()).unwrap();
    assert_eq!(reopened.read_wal().unwrap().len(), 1);
    assert!(!tmp_wal.exists());
    fs::write(&tmp_wal, &intact).unwrap();
    fs::write(reopened.wal_path(), b"corrupt").unwrap();
    assert!(JournalStore::open(&root, clock).is_err());
    assert!(append("later".into()).is_err());
    assert_eq!(fs::read(reopened.wal_path()).unwrap(), b"corrupt");
    assert_eq!(fs::read(tmp_wal).unwrap(), intact);
}

#[test]
fn wal_rejects_an_aliased_lock_and_a_rewind_to_a_whole_record() {
    let tmp = TempDir::new("wal-rewind");
    let root = tmp.path().join("journal");
    let clock = Arc::new(MockClock::new(1_000));
    let writer = JournalStore::open(&root, clock.clone()).unwrap();
    let reject = WalEventKind::Rejected {
        reason: "declined".into(),
    };
    writer
        .append_wal("prob:fixture", 1, reject.clone())
        .unwrap();
    let first = fs::read(writer.wal_path()).unwrap();
    let reader = JournalStore::open(&root, clock.clone()).unwrap();
    writer
        .append_wal("prob:fixture", 2, reject.clone())
        .unwrap();
    assert_eq!(reader.read_wal().unwrap().len(), 2);
    fs::write(writer.wal_path(), first).unwrap();
    assert!(reader.read_wal().is_err());
    assert!(reader.append_wal("prob:fixture", 3, reject).is_err());
    fs::remove_file(root.join(".wal.lock")).unwrap();
    fs::hard_link(writer.wal_path(), root.join(".wal.lock")).unwrap();
    assert!(JournalStore::open(&root, clock).is_err());
}

#[test]
fn wal_upgrade_compacts_large_history_only_if_the_protected_set_fits() {
    let tmp = TempDir::new("wal-upgrade");
    let clock = Arc::new(MockClock::new(1_000));
    let reason = "x".repeat(1024 * 1024);
    for distinct_workspaces in [true, false] {
        let root = tmp.path().join(format!("journal-{distinct_workspaces}"));
        fs::create_dir(&root).unwrap();
        let path = root.join("wal.ndjson");
        let mut file = fs::File::create(&path).unwrap();
        for seq in 1..=17 {
            let workspace = if distinct_workspaces { seq } else { 1 };
            writeln!(file, r#"{{"seq":{seq},"workspace_id":"{workspace:064x}","timestamp_ms":1,"session_id":"sample","generation":{seq},"kind":{{"rejected":{{"reason":"{reason}"}}}}}}"#).unwrap();
        }
        let size = file.metadata().unwrap().len();
        drop(file);
        let result = JournalStore::open(&root, clock.clone());
        if distinct_workspaces {
            assert!(matches!(result, Err(RepairError::PolicyViolation(_))));
            assert_eq!(fs::metadata(path).unwrap().len(), size);
        } else {
            let journal = result.unwrap();
            assert!(fs::metadata(path).unwrap().len() <= 16 * 1024 * 1024);
            assert_eq!(journal.read_wal().unwrap().last().unwrap().seq, 17);
        }
    }
}

#[test]
fn separate_journal_openers_serialize_records_and_report_corruption() {
    let tmp = TempDir::new("parallel-journal");
    let root = tmp.path().join("shared");
    let clock = Arc::new(MockClock::new(9_000));
    let journals = (0..4)
        .map(|_| JournalStore::open(&root, clock.clone()).unwrap())
        .collect::<Vec<_>>();
    std::thread::scope(|scope| {
        for (i, journal) in journals.iter().enumerate() {
            scope.spawn(move || {
                for generation in 1..=8 {
                    journal
                        .append_wal(
                            &format!("prob:parallel-{i}"),
                            generation,
                            WalEventKind::Rejected {
                                reason: "fixture".into(),
                            },
                        )
                        .unwrap();
                }
            });
        }
    });
    let entries = journals[0].read_wal().unwrap();
    assert_eq!(entries.len(), 32);
    assert!(
        entries
            .iter()
            .enumerate()
            .all(|(i, e)| e.seq == i as u64 + 1)
    );
    let mut file = fs::OpenOptions::new()
        .append(true)
        .open(journals[0].wal_path())
        .unwrap();
    file.write_all(b"partial").unwrap();
    assert!(journals[0].read_wal().is_err());
    assert!(JournalStore::open(&root, clock).is_err());
}

#[test]
fn interrupted_apply_and_restore_reconcile_only_recognized_bytes_in_the_same_workspace() {
    use wingwalk_repair::BackupState;
    for state in [BackupState::Applying, BackupState::Reverting] {
        for changed in 0..=3 {
            let tmp = TempDir::new("restart");
            let ws = tmp.path().join("ws");
            let other = tmp.path().join("other");
            let root = tmp.path().join("journal");
            fs::create_dir(&ws).unwrap();
            fs::create_dir(&other).unwrap();
            let clock = Arc::new(MockClock::new(9_000));
            let journal = JournalStore::open(&root, clock.clone()).unwrap();
            let files = ["edit.rs", "add.rs", "remove.rs"].map(str::to_owned);
            let write_before = |index: usize| {
                if index == 1 {
                    let _ = fs::remove_file(ws.join(&files[index]));
                } else {
                    fs::write(ws.join(&files[index]), "before").unwrap();
                }
            };
            let write_after = |index: usize| {
                if index == 2 {
                    fs::remove_file(ws.join(&files[index])).unwrap();
                } else {
                    fs::write(ws.join(&files[index]), "after").unwrap();
                }
            };
            for i in 0..3 {
                write_before(i);
            }
            let backup = journal
                .create_streaming_backup("prob:transaction", 3, &ws, &files, "fixture")
                .unwrap();
            for i in 0..3 {
                write_after(i);
            }
            let mut manifest = journal.record_applied_state(&backup.backup_id).unwrap();
            manifest.state = state;
            let path = journal
                .backups_dir()
                .join(&backup.backup_id)
                .join("manifest.json");
            fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
            for i in 0..3 {
                if (state == BackupState::Applying && i >= changed)
                    || (state == BackupState::Reverting && i < changed)
                {
                    write_before(i);
                }
            }
            let unrelated =
                WorkspaceActor::new(RepairPolicy::new(&other), &root, clock.clone()).unwrap();
            assert!(unrelated.all_sessions().is_empty());
            let gc = unrelated
                .run_startup_gc(
                    Some(0),
                    Some(&MockLiveness {
                        alive: BTreeSet::new(),
                    }),
                )
                .unwrap();
            assert!(gc.pruned_backups.is_empty());
            assert_eq!(journal.load_backup(&backup.backup_id).unwrap().state, state);
            let expected = fs::read(ws.join("edit.rs")).unwrap();
            fs::write(ws.join("edit.rs"), "user edit").unwrap();
            assert!(matches!(
                WorkspaceActor::new(RepairPolicy::new(&ws), &root, clock.clone()),
                Err(RepairError::UndoConflict(_))
            ));
            assert_eq!(fs::read(ws.join("edit.rs")).unwrap(), b"user edit");
            fs::write(ws.join("edit.rs"), expected).unwrap();
            let restarted = WorkspaceActor::new(RepairPolicy::new(&ws), &root, clock).unwrap();
            assert!(restarted.all_sessions().is_empty());
            assert_eq!(fs::read(ws.join("edit.rs")).unwrap(), b"before");
            assert_eq!(fs::read(ws.join("remove.rs")).unwrap(), b"before");
            assert!(!ws.join("add.rs").exists());
            assert_eq!(
                journal.load_backup(&backup.backup_id).unwrap().state,
                BackupState::Reverted
            );
        }
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn approved_verification_is_mandatory_bound_to_the_lease_and_fails_closed() {
    for command in ["/usr/bin/false", "/usr/bin/true"] {
        let tmp = TempDir::new("verified");
        let ws = tmp.path().join("ws");
        fs::create_dir(&ws).unwrap();
        fs::write(ws.join("edit.rs"), "before").unwrap();
        let mut policy = RepairPolicy::new(&ws);
        policy.verify_cmd = Some(vec![command.to_owned()]);
        let mut actor = WorkspaceActor::new(
            policy,
            tmp.path().join("journal"),
            Arc::new(MockClock::new(1)),
        )
        .unwrap();
        let sid = CanonicalProblemId::parse("prob:check").unwrap();
        let (lease, _) = actor.prepare_staging(&sid).unwrap();
        fs::write(lease.patch_root.join("edit.rs"), "after").unwrap();
        let (vm, _) = actor
            .finalize_staging(
                &sid,
                lease.generation,
                FinalizeStagingInput {
                    worktree_verify_passed: Some(true),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(vm.worktree_verify_passed, None);
        assert!(
            actor
                .approve_and_promote(&sid, lease.generation, &vm.patch_sha256)
                .is_err()
        );
        assert!(
            actor
                .prepare_verification(&sid, lease.generation, "wrong digest")
                .is_err()
        );
        let job = actor
            .prepare_verification(&sid, lease.generation, &vm.patch_sha256)
            .unwrap()
            .unwrap();
        let result = job.run().await.unwrap();
        let recorded = actor.record_verification(result);
        let approved = actor.approve_and_promote(&sid, lease.generation, &vm.patch_sha256);
        if command == "/usr/bin/false" {
            assert!(recorded.is_err());
            assert!(approved.is_err());
            assert_eq!(fs::read(ws.join("edit.rs")).unwrap(), b"before");
        } else {
            recorded.unwrap();
            assert!(approved.unwrap().verified);
            assert_eq!(fs::read(ws.join("edit.rs")).unwrap(), b"after");
        }
    }
}

#[cfg(unix)]
#[test]
fn undo_preserves_path_modes_for_deleted_identical_files_after_restart() {
    use std::os::unix::fs::PermissionsExt;
    use wingwalk_repair::BackupState;
    for interrupted in [false, true] {
        let tmp = TempDir::new("restore-modes");
        let root = tmp.path().join("journal");
        let ws = tmp.path().join("ws");
        fs::create_dir(&ws).unwrap();
        let inputs = [("secret.rs", 0o600), ("script.rs", 0o755)];
        for (filename, mode) in inputs {
            fs::write(ws.join(filename), b"identical\n").unwrap();
            fs::set_permissions(ws.join(filename), fs::Permissions::from_mode(mode)).unwrap();
        }
        let clock = Arc::new(MockClock::new(1_000));
        let open = || WorkspaceActor::new(RepairPolicy::new(&ws), &root, clock.clone()).unwrap();
        let mut actor = open();
        let sid = CanonicalProblemId::parse("prob:modes").unwrap();
        let (lease, _cancel) = actor.prepare_staging(&sid).unwrap();
        for (filename, _) in inputs {
            fs::remove_file(lease.patch_root.join(filename)).unwrap();
        }
        let (vm, _) = actor
            .finalize_staging(&sid, lease.generation, FinalizeStagingInput::default())
            .unwrap();
        let mut manifest = actor
            .approve_and_promote(&sid, lease.generation, &vm.patch_sha256)
            .unwrap();
        assert_eq!(manifest.files[0].backup_blob, manifest.files[1].backup_blob);
        assert!(inputs.iter().all(|(name, _)| !ws.join(name).exists()));
        if interrupted {
            manifest.state = BackupState::Reverting;
            fs::write(
                actor
                    .journal()
                    .backups_dir()
                    .join(&manifest.backup_id)
                    .join("manifest.json"),
                serde_json::to_vec(&manifest).unwrap(),
            )
            .unwrap();
        }
        drop(actor);
        let mut restarted = open();
        if !interrupted {
            assert!(matches!(
                restarted.undo_repair(&sid, None, false).unwrap(),
                UndoOutcome::Restored { .. }
            ));
        }
        for (filename, mode) in inputs {
            let path = ws.join(filename);
            assert_eq!(fs::read(&path).unwrap(), b"identical\n");
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
                mode
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn undo_checks_permission_edits_refuses_unsafe_metadata_and_restores_legacy_privately() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new("mode-checks");
    let ws = tmp.path().join("ws");
    fs::create_dir(&ws).unwrap();
    let file = ws.join("app.rs");
    fs::write(&file, "original").unwrap();
    let journal =
        JournalStore::open(tmp.path().join("journal"), Arc::new(MockClock::new(1_000))).unwrap();
    let id = journal
        .create_streaming_backup("prob:conflict", 2, &ws, &["app.rs".into()], "digest")
        .unwrap()
        .backup_id;
    fs::write(&file, "edited").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).unwrap();
    journal.record_applied_state(&id).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(
        journal.undo_backup(&id, false).unwrap(),
        UndoOutcome::Conflict { .. }
    ));
    assert_eq!(fs::read_to_string(&file).unwrap(), "edited");

    fs::remove_file(&file).unwrap();
    let mut manifest = journal.record_applied_state(&id).unwrap();
    let path = journal.backups_dir().join(&id).join("manifest.json");
    manifest.files[0].before_mode = Some(0o4755);
    fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    assert!(journal.undo_backup(&id, false).is_err());
    assert!(!file.exists());
    manifest.files[0].before_mode = None;
    fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    assert!(journal.undo_backup(&id, false).is_err());
    assert!(!file.exists());
    manifest.schema_version = 3;
    fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    journal.undo_backup(&id, false).unwrap();
    assert_eq!(fs::read_to_string(&file).unwrap(), "original");
    assert_eq!(
        fs::metadata(&file).unwrap().permissions().mode() & 0o7777,
        0o600
    );
}

#[test]
fn wal_replays_only_the_exact_pending_append_once_across_restart() {
    let tmp = TempDir::new("wal-pending");
    let root = tmp.path().join("journal");
    let clock = Arc::new(MockClock::new(1_000));
    let open = || JournalStore::open(&root, clock.clone());
    let writer = open().unwrap();
    let reject = WalEventKind::Rejected {
        reason: "declined".into(),
    };
    writer.append_wal("prob:first", 1, reject.clone()).unwrap();
    let wal = writer.wal_path();
    let original = fs::read(&wal).unwrap();
    writer.append_wal("prob:second", 2, reject).unwrap();
    let committed = fs::read(&wal).unwrap();
    let pending = &committed[original.len()..];
    let intent = root.join(".wal.pending");
    for cut in [0, 1, 9, pending.len() - 1, pending.len()] {
        fs::write(&wal, &committed[..original.len() + cut]).unwrap();
        fs::write(&intent, pending).unwrap();
        let entries = open().unwrap().read_wal().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].session_id, "prob:second");
        assert_eq!(fs::read(&wal).unwrap(), committed);
        assert!(!intent.exists());
        assert_eq!(open().unwrap().read_wal().unwrap().len(), 2);
    }
    fs::write(&intent, pending).unwrap();
    let mismatch = [original.as_slice(), br#"{"seq":4,"#].concat();
    fs::write(&wal, &mismatch).unwrap();
    assert!(open().is_err());
    assert_eq!(fs::read(&wal).unwrap(), mismatch);
    assert_eq!(fs::read(&intent).unwrap(), pending);
}

#[test]
fn wal_preserves_torn_legacy_evidence_and_recovers_each_workspace_under_lock() {
    use wingwalk_repair::BackupState;
    let tmp = TempDir::new("wal-legacy-tail");
    let root = tmp.path().join("journal");
    let ws = tmp.path().join("ws");
    let other = tmp.path().join("other");
    fs::create_dir(&ws).unwrap();
    fs::create_dir(&other).unwrap();
    let clock = Arc::new(MockClock::new(1_000));
    let open = |path: &Path| WorkspaceActor::new(RepairPolicy::new(path), &root, clock.clone());
    let actor = open(&ws).unwrap();
    let file = ws.join("lib.rs");
    fs::write(&file, "before").unwrap();
    let journal = actor.journal();
    let id = journal
        .create_streaming_backup("prob:recovery", 7, &ws, &["lib.rs".into()], "digest")
        .unwrap()
        .backup_id;
    fs::write(&file, "after").unwrap();
    let mut manifest = journal.record_applied_state(&id).unwrap();
    manifest.state = BackupState::Applying;
    fs::write(
        journal.backups_dir().join(&id).join("manifest.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    let path = journal.wal_path();
    let prefix = fs::read(&path).unwrap();
    let torn = [prefix.as_slice(), br#"{"seq":2,"#].concat();
    fs::write(&path, &torn).unwrap();
    drop(actor);

    let outsider = open(&other).unwrap();
    assert_eq!(fs::read(&path).unwrap(), prefix);
    assert_eq!(fs::read_to_string(&file).unwrap(), "after");
    let evidence = root.join("wal.torn.ndjson");
    assert_eq!(fs::read(&evidence).unwrap(), torn);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&evidence).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let restarted = open(&ws).unwrap();
    assert_eq!(fs::read_to_string(&file).unwrap(), "before");
    assert_eq!(
        restarted.journal().load_backup(&id).unwrap().state,
        BackupState::Reverted
    );
    assert_eq!(
        outsider
            .journal()
            .append_wal(
                "prob:other",
                1,
                WalEventKind::Rejected {
                    reason: "cancelled".into()
                }
            )
            .unwrap()
            .seq,
        3
    );
    assert_eq!(fs::read(&evidence).unwrap(), torn);

    let interior = [prefix.as_slice(), b"{\"seq\":2,\n{\"seq\":3,"].concat();
    fs::write(&path, &interior).unwrap();
    assert!(open(&ws).is_err());
    assert_eq!(fs::read(path).unwrap(), interior);
    assert_eq!(fs::read(evidence).unwrap(), torn);
}
