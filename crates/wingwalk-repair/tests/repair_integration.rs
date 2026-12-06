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

    let (_vm, _bundle) = actor
        .finalize_staging(&sid, lease.generation, FinalizeStagingInput::default())
        .unwrap();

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

    // 3-way undo check MUST detect user edit conflict and refuse to clobber `99`!
    let conflict = actor2.undo_repair(&sid, Some(&backup_id), false).unwrap();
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
}
