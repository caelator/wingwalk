#![forbid(unsafe_code)]

use std::{fs, path::PathBuf, sync::Arc};
use wingwalk_core::MockClock;
use wingwalk_protocol::CanonicalProblemId;
use wingwalk_repair::{
    FinalizeStagingInput, RepairError, RepairPolicy, StagingLease, WorkspaceActor, safe_git_command,
};
use wingwalk_sandbox::EphemeralSandbox;

struct Project {
    root: PathBuf,
    journal: PathBuf,
    _sandbox: EphemeralSandbox,
}

impl Project {
    fn new() -> Self {
        let sandbox = EphemeralSandbox::new("verification-test").unwrap();
        let root = sandbox.path().join("ws");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("a.rs"), "before").unwrap();
        fs::write(root.join("b.rs"), "after").unwrap();
        fs::write(root.join("project.toml"), "version=1").unwrap();
        Self {
            root,
            journal: sandbox.path().join("journal"),
            _sandbox: sandbox,
        }
    }

    fn git(&self, args: &[&str]) {
        let out = safe_git_command(&self.root)
            .args(["-c", "user.name=Test", "-c", "user.email=test@example.com"])
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn stage(
        &self,
        policy: RepairPolicy,
    ) -> (WorkspaceActor, CanonicalProblemId, StagingLease, String) {
        let mut actor =
            WorkspaceActor::new(policy, &self.journal, Arc::new(MockClock::new(1))).unwrap();
        let id = CanonicalProblemId::parse("test:inputs").unwrap();
        let (lease, _) = actor.prepare_staging(&id).unwrap();
        fs::write(lease.patch_root.join("a.rs"), "after").unwrap();
        let (vm, _) = actor
            .finalize_staging(&id, lease.generation, FinalizeStagingInput::default())
            .unwrap();
        (actor, id, lease, vm.patch_sha256)
    }
}

#[test]
fn same_bytes_on_another_git_branch_or_commit_require_fresh_review() {
    for checkout in [true, false] {
        let p = Project::new();
        p.git(&["init", "-b", "main"]);
        p.git(&["add", "."]);
        p.git(&["commit", "-m", "baseline"]);
        let (mut actor, id, lease, digest) = p.stage(RepairPolicy::new(&p.root));
        if checkout {
            p.git(&["switch", "-c", "different-branch"]);
        } else {
            p.git(&["commit", "--allow-empty", "-m", "different commit"]);
        }
        assert!(matches!(
            actor.approve_and_promote(&id, lease.generation, &digest),
            Err(RepairError::ToctouViolation(_))
        ));
        assert_eq!(fs::read(p.root.join("a.rs")).unwrap(), b"before");
    }
}

#[test]
fn input_change_during_checkpoint_blocks_first_write() {
    let p = Project::new();
    let (mut actor, id, lease, digest) = p.stage(RepairPolicy::new(&p.root));
    let outcome = actor.approve_and_promote_with_checkpoint(&id, lease.generation, &digest, |_| {
        fs::write(p.root.join("project.toml"), "version=2")?;
        Ok(())
    });
    assert!(matches!(outcome, Err(RepairError::ToctouViolation(_))));
    assert_eq!(fs::read(p.root.join("project.toml")).unwrap(), b"version=2");
    assert_eq!(fs::read(p.root.join("a.rs")).unwrap(), b"before");
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn verification_of_an_older_dependency_cannot_certify_the_live_project() {
    let p = Project::new();
    let mut policy = RepairPolicy::new(&p.root);
    policy.verify_cmd = Some(vec!["/usr/bin/cmp".into(), "a.rs".into(), "b.rs".into()]);
    let (mut actor, id, lease, digest) = p.stage(policy);
    let job = actor
        .prepare_verification(&id, lease.generation, &digest)
        .unwrap()
        .unwrap();
    fs::write(p.root.join("b.rs"), "newer").unwrap();
    actor.record_verification(job.run().await.unwrap()).unwrap();
    assert!(matches!(
        actor.approve_and_promote(&id, lease.generation, &digest),
        Err(RepairError::ToctouViolation(_))
    ));
    assert!(matches!(
        actor.session_snapshot(&id).unwrap().repair,
        wingwalk_repair::RepairState::Failed { .. }
    ));
    assert_eq!(fs::read(p.root.join("a.rs")).unwrap(), b"before");
    assert_eq!(fs::read(p.root.join("b.rs")).unwrap(), b"newer");
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn generated_artifacts_are_scratch_only_and_preexisting_ignored_inputs_stay_protected() {
    for overwrite in [false, true] {
        let p = Project::new();
        fs::write(p.root.join(".gitignore"), "dist/\n").unwrap();
        for dir in ["dist", ".build", ".pytest_cache"] {
            fs::create_dir(p.root.join(dir)).unwrap();
        }
        fs::write(p.root.join("dist/existing.js"), "preserve").unwrap();
        let mut policy = RepairPolicy::new(&p.root);
        policy.verify_cmd = Some(vec![
            "/usr/bin/touch".into(),
            "dist/app.js".into(),
            ".build/cache".into(),
            ".pytest_cache/data".into(),
        ]);
        policy.build_cmd = Some(if overwrite {
            vec!["/bin/cp".into(), "a.rs".into(), "dist/existing.js".into()]
        } else {
            vec!["/bin/test".into(), "-f".into(), "dist/app.js".into()]
        });
        let (mut actor, id, lease, digest) = p.stage(policy);
        let job = actor
            .prepare_verification(&id, lease.generation, &digest)
            .unwrap()
            .unwrap();
        let result = job.run().await;
        assert!(!lease.patch_root.join("dist/app.js").exists());
        assert_eq!(
            fs::read(lease.patch_root.join("dist/existing.js")).unwrap(),
            b"preserve"
        );
        if overwrite {
            assert!(matches!(result, Err(RepairError::ToctouViolation(_))));
            assert!(
                actor
                    .approve_and_promote(&id, lease.generation, &digest)
                    .is_err()
            );
            assert_eq!(fs::read(p.root.join("a.rs")).unwrap(), b"before");
        } else {
            actor.record_verification(result.unwrap()).unwrap();
            assert!(
                actor
                    .approve_and_promote(&id, lease.generation, &digest)
                    .unwrap()
                    .verified
            );
            assert_eq!(fs::read(p.root.join("a.rs")).unwrap(), b"after");
        }
        assert!(!p.root.join("dist/app.js").exists());
        assert!(!p.root.join(".build/cache").exists());
        assert!(!p.root.join(".pytest_cache/data").exists());
    }
}

#[test]
fn git_cannot_hide_verification_inputs_in_untracked_ignored_or_excluded_paths() {
    for (file, tracked) in [
        ("local.toml", false),
        ("ignored.toml", false),
        ("target/src.rs", true),
    ] {
        let p = Project::new();
        p.git(&["init", "-b", "main"]);
        fs::write(p.root.join(".gitignore"), "ignored.toml\n").unwrap();
        if tracked {
            fs::create_dir(p.root.join("target")).unwrap();
            fs::write(p.root.join(file), "required").unwrap();
        }
        p.git(&["add", "."]);
        p.git(&["commit", "-m", "baseline"]);
        if !tracked {
            fs::write(p.root.join(file), "required").unwrap();
        }
        let mut policy = RepairPolicy::new(&p.root);
        policy.verify_cmd = Some(vec!["/usr/bin/true".into()]);
        let mut actor =
            WorkspaceActor::new(policy, &p.journal, Arc::new(MockClock::new(1))).unwrap();
        let id = CanonicalProblemId::parse("test:inputs").unwrap();
        assert!(
            matches!(
                actor.prepare_staging(&id),
                Err(RepairError::PolicyViolation(_))
            ),
            "{file}"
        );
        assert_eq!(fs::read(p.root.join(file)).unwrap(), b"required");
    }
}

#[cfg(unix)]
#[test]
fn a_mode_only_live_change_invalidates_the_review() {
    use std::os::unix::fs::PermissionsExt;
    let p = Project::new();
    let file = p.root.join("b.rs");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    let (mut actor, id, lease, digest) = p.stage(RepairPolicy::new(&p.root));
    fs::set_permissions(&file, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(matches!(
        actor.approve_and_promote(&id, lease.generation, &digest),
        Err(RepairError::ToctouViolation(_))
    ));
    assert_eq!(fs::read(p.root.join("a.rs")).unwrap(), b"before");
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn git_checks_receive_launch_config_and_output_dirs_but_never_the_live_journal_or_cache() {
    let mut p = Project::new();
    p.git(&["init", "-b", "main"]);
    p.git(&["add", "."]);
    p.git(&["commit", "-m", "baseline"]);
    p.journal = p.root.join(".wingwalk/journal");
    fs::create_dir(p.root.join(".wingwalk")).unwrap();
    fs::write(p.root.join("wingwalk.toml"), "version=1").unwrap();
    fs::create_dir(p.root.join("dist")).unwrap();
    for dir in ["target", "node_modules"] {
        fs::create_dir(p.root.join(dir)).unwrap();
        fs::write(p.root.join(dir).join("fixture"), "unrelated cache").unwrap();
    }
    let mut policy = RepairPolicy::new(&p.root);
    policy.verify_cmd = Some(vec![
        "/usr/bin/cmp".into(),
        "wingwalk.toml".into(),
        "project.toml".into(),
    ]);
    policy.build_cmd = Some(vec!["/usr/bin/touch".into(), "dist/build.js".into()]);
    let (mut actor, id, lease, digest) = p.stage(policy);
    for excluded in [".wingwalk", "wingwalk.toml", "target", "node_modules"] {
        assert!(!lease.patch_root.join(excluded).exists());
    }
    let job = actor
        .prepare_verification(&id, lease.generation, &digest)
        .unwrap()
        .unwrap();
    actor.record_verification(job.run().await.unwrap()).unwrap();
    assert!(
        actor
            .approve_and_promote(&id, lease.generation, &digest)
            .unwrap()
            .verified
    );
    assert!(!p.root.join("dist/build.js").exists());
}

#[test]
fn a_failed_git_checkout_never_falls_back_to_copying_ignored_files() {
    let p = Project::new();
    p.git(&["init", "-b", "main"]);
    fs::write(p.root.join(".gitignore"), "private.txt\n").unwrap();
    fs::write(p.root.join("private.txt"), "private").unwrap();
    let mut actor = WorkspaceActor::new(
        RepairPolicy::new(&p.root),
        &p.journal,
        Arc::new(MockClock::new(1)),
    )
    .unwrap();
    let id = CanonicalProblemId::parse("test:unborn").unwrap();
    assert!(actor.prepare_staging(&id).is_err());
    assert_eq!(fs::read(p.root.join("private.txt")).unwrap(), b"private");
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn verification_can_write_private_user_cache_without_using_the_launchers_target_dir() {
    let p = Project::new();
    let mut policy = RepairPolicy::new(&p.root);
    policy.verify_cmd = Some(vec![
        "/bin/sh".into(),
        "-c".into(),
        r#"test -z "$CARGO_TARGET_DIR" && mkdir "$XDG_CACHE_HOME" && touch "$HOME/cache-test""#
            .into(),
    ]);
    let (mut actor, id, lease, digest) = p.stage(policy);
    let job = actor
        .prepare_verification(&id, lease.generation, &digest)
        .unwrap()
        .unwrap();
    actor.record_verification(job.run().await.unwrap()).unwrap();
    assert!(!lease.patch_root.join("cache-test").exists());
    assert!(
        actor
            .approve_and_promote(&id, lease.generation, &digest)
            .unwrap()
            .verified
    );
}
