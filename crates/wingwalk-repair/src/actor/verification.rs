//! Snapshot binding for isolated verification and promotion.

use super::{StagingDirGuard, run_check, snapshot_identity};
use crate::error::{RepairError, Result};
use crate::merkle::{
    FileDigestEntry, MerkleSnapshot, SnapshotEntryKind, hash_file_streaming, snapshot_merkle_tree,
};
use crate::policy::safe_git_command;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use tokio::sync::watch;

/// Identity of the *live* inputs at staging time. A detached Git worktree
/// has its own HEAD and omits local untracked inputs, so its snapshot alone
/// cannot detect a changed live checkout.
#[derive(PartialEq, Eq)]
pub(super) struct LiveInputs {
    root: PathBuf,
    #[cfg(unix)]
    directory: (u64, u64),
    head: Option<Vec<u8>>,
    git_control: String,
    files: String,
    config: Option<FileDigestEntry>,
    modes: BTreeMap<PathBuf, u32>,
}

fn regular_file_modes(root: &Path, tree: &MerkleSnapshot) -> Result<BTreeMap<PathBuf, u32>> {
    let mut modes = BTreeMap::new();
    for (path, entry) in &tree.entries {
        if entry.kind != SnapshotEntryKind::File {
            continue;
        }
        let meta = fs::symlink_metadata(root.join(path))?;
        if !meta.is_file() {
            return Err(RepairError::ToctouViolation(
                "verification input changed type".into(),
            ));
        }
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode() & 0o7777
        };
        #[cfg(not(unix))]
        let mode = u32::from(meta.permissions().readonly());
        modes.insert(path.clone(), mode);
    }
    Ok(modes)
}

impl LiveInputs {
    pub(super) fn capture(root: &Path, tree: &MerkleSnapshot) -> Result<Self> {
        let root = fs::canonicalize(root)?;
        let head = if root.join(".git").try_exists()? {
            // .git/HEAD can be a symbolic ref. Also bind the resolved commit,
            // including an empty value in a repository with an unborn branch.
            let output = safe_git_command(&root)
                .args(["rev-parse", "--revs-only", "HEAD"])
                .output()?;
            if !output.status.success()
                || !safe_git_command(&root)
                    .args(["diff", "--quiet", "--cached", "--"])
                    .status()?
                    .success()
            {
                return Err(RepairError::ToctouViolation(
                    "cannot confirm the original Git checkout and clean index".into(),
                ));
            }
            Some(output.stdout)
        } else {
            None
        };
        #[cfg(unix)]
        let directory = {
            use std::os::unix::fs::MetadataExt;
            let meta = fs::metadata(&root)?;
            (meta.dev(), meta.ino())
        };
        Ok(Self {
            root: root.clone(),
            #[cfg(unix)]
            directory,
            head,
            git_control: tree.git_control_hash.clone(),
            files: tree.root_hash.clone(),
            config: tree.entries.get(Path::new("wingwalk.toml")).cloned(),
            modes: regular_file_modes(&root, tree)?,
        })
    }

    pub(super) fn check_isolation(
        &self,
        live: &MerkleSnapshot,
        staged: &MerkleSnapshot,
    ) -> Result<()> {
        if self.head.is_some() {
            // An excluded build cache must not hide version-controlled inputs.
            let excluded = safe_git_command(&self.root)
                .args([
                    "ls-files",
                    "-z",
                    "--",
                    ":(glob)**/target/**",
                    ":(glob)**/node_modules/**",
                    ".wingwalk/",
                ])
                .output()?;
            if !excluded.status.success() || !excluded.stdout.is_empty() {
                return Err(RepairError::PolicyViolation(
                    "cannot verify tracked files in excluded cache or launcher directories".into(),
                ));
            }
        }
        for (path, input) in &live.entries {
            if input.kind != SnapshotEntryKind::File {
                return Err(RepairError::PolicyViolation(
                    "verification does not support symlinked project inputs".into(),
                ));
            }
            if !staged.entries.contains_key(path)
                && path != Path::new("wingwalk.toml")
                && !generated(path)
            {
                return Err(RepairError::PolicyViolation(format!(
                    "verification input `{}` is absent from isolated staging; review untracked or ignored files",
                    path.display()
                )));
            }
        }
        Ok(())
    }

    /// Only the offline scratch copy receives an untracked launcher config.
    /// Never add ignored or untracked files to a provider's Git worktree.
    fn prepare_scratch(&self, root: &Path, tree: &mut MerkleSnapshot) -> Result<()> {
        let config = Path::new("wingwalk.toml");
        if let Some(expected) = &self.config
            && !tree.entries.contains_key(config)
        {
            let source = self.root.join(config);
            let dest = root.join(config);
            if !fs::symlink_metadata(&source)?.is_file() || dest.try_exists()? {
                return Err(RepairError::ToctouViolation(
                    "unexpected launcher config path".into(),
                ));
            }
            fs::copy(source, &dest)?;
            if hash_file_streaming(&dest)?.1 != expected.sha256_hex {
                return Err(RepairError::ToctouViolation(
                    "launcher config changed during staging".into(),
                ));
            }
            tree.entries.insert(config.to_path_buf(), expected.clone());
        }
        // Git omits empty output directories, even ones an existing build uses.
        for name in GENERATED_DIRS {
            if fs::symlink_metadata(self.root.join(name)).is_ok_and(|m| m.is_dir())
                && !root.join(name).try_exists()?
            {
                fs::create_dir(root.join(name))?;
            }
        }
        // The journal preserves the live destination's mode and creates new
        // files privately. Run checks with those exact eventual permissions.
        #[cfg(unix)]
        for (path, mode) in regular_file_modes(root, tree)? {
            use std::os::unix::fs::PermissionsExt;
            let intended = self.modes.get(&path).copied().unwrap_or(0o600);
            if mode != intended {
                fs::set_permissions(root.join(path), fs::Permissions::from_mode(intended))?;
            }
        }
        Ok(())
    }

    /// Before writing, check all inputs. After writing, the journal has
    /// checked the exact patch digest, so substitute the original touched
    /// entries and require every other input to still match the same baseline.
    pub(super) fn validate(
        &self,
        root: &Path,
        applied: Option<(&MerkleSnapshot, &[String])>,
    ) -> Result<()> {
        let mut tree = snapshot_merkle_tree(root)?;
        let mut current = Self::capture(root, &tree)?;
        if let Some((original, paths)) = applied {
            for path in paths {
                let path = Path::new(path);
                let before = self.modes.get(path).copied();
                if current
                    .modes
                    .get(path)
                    .is_some_and(|mode| *mode != before.unwrap_or(0o600))
                {
                    return Err(RepairError::ToctouViolation(
                        "applied file permissions changed".into(),
                    ));
                }
                if let Some(mode) = before {
                    current.modes.insert(path.to_path_buf(), mode);
                } else {
                    current.modes.remove(path);
                }
            }
            tree.restore_inputs(original, paths);
            current.files = tree.root_hash;
        }
        if *self != current {
            return Err(RepairError::ToctouViolation(
                "live workspace inputs or Git checkout changed since staging; restage the repair"
                    .into(),
            ));
        }
        Ok(())
    }
}

/// Output directories apply only to newly generated scratch artifacts.
/// Existing inputs remain protected even under a generated or ignored path.
const GENERATED_DIRS: &[&str] = &[
    "dist",
    ".build",
    ".pytest_cache",
    "__pycache__",
    "build",
    "coverage",
];

fn generated(path: &Path) -> bool {
    path.parent().is_some_and(|p| {
        p.iter()
            .any(|name| name.to_str().is_some_and(|s| GENERATED_DIRS.contains(&s)))
    })
}

pub(super) async fn verify_copy(
    proposal: &Path,
    expected: &(String, String),
    live: Option<&LiveInputs>,
    commands: &[Vec<String>],
    cancel: watch::Receiver<bool>,
) -> Result<bool> {
    if *cancel.borrow() || cancel.has_changed().is_err() {
        return Err(RepairError::Canceled);
    }
    let scratch = StagingDirGuard::copy_workspace(proposal)?;
    let mut inputs = snapshot_merkle_tree(&scratch.path)?;
    if inputs.root_hash != expected.0 || snapshot_identity(proposal)? != *expected {
        return Err(RepairError::ToctouViolation(
            "verification copy differs from the reviewed proposal".into(),
        ));
    }
    if let Some(live) = live {
        live.prepare_scratch(&scratch.path, &mut inputs)?;
    }
    let input_modes = regular_file_modes(&scratch.path, &inputs)?;
    for argv in commands {
        if *cancel.borrow() || cancel.has_changed().is_err() {
            return Err(RepairError::Canceled);
        }
        let passed = run_check(&scratch.path, argv, cancel.clone()).await?;
        if fs::symlink_metadata(scratch.path.join(".git")).is_ok() {
            return Err(RepairError::ToctouViolation(
                "verification created Git control data".into(),
            ));
        }
        let checked = snapshot_merkle_tree(&scratch.path)?;
        let checked_modes = regular_file_modes(&scratch.path, &checked)?;
        if inputs
            .entries
            .iter()
            .any(|(path, entry)| checked.entries.get(path) != Some(entry))
            || input_modes
                .iter()
                .any(|(path, mode)| checked_modes.get(path) != Some(mode))
            || checked
                .entries
                .keys()
                .any(|path| !inputs.entries.contains_key(path) && !generated(path))
        {
            return Err(RepairError::ToctouViolation(
                "verification changed source inputs".into(),
            ));
        }
        if !passed {
            return Ok(false);
        }
    }
    if snapshot_identity(proposal)? != *expected {
        return Err(RepairError::ToctouViolation(
            "reviewed proposal changed during verification".into(),
        ));
    }
    Ok(true)
}
