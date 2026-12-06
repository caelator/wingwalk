#![forbid(unsafe_code)]

//! Hardened `git` signed-HEAD verification before live promote or deploy.
//!
//! Neutralizes malicious repository `.git/config` and `.git/hooks` overrides by forcing
//! `-c core.hooksPath=/dev/null`, `-c core.fsmonitor=false`, `-c diff.external=`,
//! `-c core.pager=cat`, `-c protocol.ext.allow=never`, `-c core.sshCommand=/usr/bin/false`,
//! explicit system `gpg.ssh.program` / `gpg.program`, `--no-optional-locks`, and
//! `GIT_TERMINAL_PROMPT=0` / `GIT_CONFIG_NOSYSTEM=1`.

use crate::error::{AuthError, Result};
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use wingwalk_core::crypto::ct_eq;

/// Hardened git `-c` override arguments applied to every verification invocation.
pub const HARDENED_GIT_FLAGS: &[&str] = &[
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.untrackedCache=false",
    "-c",
    "diff.external=",
    "-c",
    "core.pager=cat",
    "-c",
    "protocol.ext.allow=never",
    "-c",
    "core.sshCommand=/usr/bin/false",
    "-c",
    "gpg.ssh.program=/usr/bin/ssh-keygen",
    "-c",
    "gpg.program=/usr/bin/gpg",
    "--no-optional-locks",
];

/// Cryptographic proof of a clean, signed git `HEAD` commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedHeadProof {
    pub head_oid: String,
    pub tree_oid: String,
    pub verifier_output: String,
}

fn hardened_git(workspace_root: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.current_dir(workspace_root)
        .args(HARDENED_GIT_FLAGS)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn validate_allowed_signers_file(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        AuthError::GitVerifyFailed(format!(
            "cannot stat allowed_signers `{}`: {e}",
            path.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(AuthError::GitVerifyFailed(format!(
            "refusing symlinked or non-regular allowed_signers file: {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (meta.permissions().mode() & 0o022) != 0 {
            return Err(AuthError::GitVerifyFailed(format!(
                "refusing group/world-writable allowed_signers file: {}",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Verifies that `workspace_root` has:
/// 1. A completely clean working tree (`git status --porcelain=v1` is empty).
/// 2. A valid `HEAD` commit whose tree OID matches `expected_tree_oid` (if provided).
/// 3. A valid cryptographic signature on `HEAD` (`git verify-commit HEAD`) verified against
///    `allowed_signers` (SSH `gpg.format=ssh` when provided, or GPG otherwise).
pub fn verify_git_signed_head(
    workspace_root: &Path,
    allowed_signers: Option<&Path>,
    expected_tree_oid: Option<&str>,
) -> Result<SignedHeadProof> {
    if !workspace_root.is_dir() {
        return Err(AuthError::GitVerifyFailed(format!(
            "workspace directory does not exist: {}",
            workspace_root.display()
        )));
    }

    if let Some(signers) = allowed_signers {
        validate_allowed_signers_file(signers)?;
    }

    // 1. Refuse dirty working trees (prevents promoting uncommitted/unverified changes).
    let status_out = hardened_git(workspace_root)
        .args(["status", "--porcelain=v1", "--untracked-files=normal"])
        .output()?;
    if !status_out.status.success() {
        return Err(AuthError::GitVerifyFailed(format!(
            "git status failed: {}",
            String::from_utf8_lossy(&status_out.stderr).trim()
        )));
    }
    if !status_out.stdout.is_empty() {
        return Err(AuthError::GitVerifyFailed(
            "refusing signed-HEAD verification on dirty working tree".into(),
        ));
    }

    // 2. Resolve HEAD commit OID and HEAD^{tree} OID.
    let head_out = hardened_git(workspace_root)
        .args(["rev-parse", "--verify", "HEAD"])
        .output()?;
    if !head_out.status.success() {
        return Err(AuthError::GitVerifyFailed(format!(
            "failed to resolve HEAD: {}",
            String::from_utf8_lossy(&head_out.stderr).trim()
        )));
    }
    let head_oid = String::from_utf8_lossy(&head_out.stdout).trim().to_owned();

    let tree_out = hardened_git(workspace_root)
        .args(["rev-parse", "--verify", "HEAD^{tree}"])
        .output()?;
    if !tree_out.status.success() {
        return Err(AuthError::GitVerifyFailed(format!(
            "failed to resolve HEAD tree OID: {}",
            String::from_utf8_lossy(&tree_out.stderr).trim()
        )));
    }
    let tree_oid = String::from_utf8_lossy(&tree_out.stdout).trim().to_owned();

    if let Some(expected_tree) = expected_tree_oid
        && !ct_eq(tree_oid.as_bytes(), expected_tree.trim().as_bytes())
    {
        return Err(AuthError::GitVerifyFailed(format!(
            "HEAD tree OID mismatch: expected `{}`, got `{tree_oid}`",
            expected_tree.trim()
        )));
    }

    // 3. Cryptographically verify HEAD commit signature.
    let mut verify_cmd = hardened_git(workspace_root);
    if let Some(signers) = allowed_signers {
        let canon_signers = fs::canonicalize(signers)?;
        verify_cmd
            .args(["-c", "gpg.format=ssh"])
            .arg("-c")
            .arg(format!(
                "gpg.ssh.allowedSignersFile={}",
                canon_signers.display()
            ));
    }
    let verify_out = verify_cmd.args(["verify-commit", "HEAD"]).output()?;
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&verify_out.stdout),
        String::from_utf8_lossy(&verify_out.stderr)
    );
    if !verify_out.status.success() {
        return Err(AuthError::GitVerifyFailed(format!(
            "HEAD commit signature verification failed: {}",
            combined.trim()
        )));
    }

    Ok(SignedHeadProof {
        head_oid,
        tree_oid,
        verifier_output: combined.trim().to_owned(),
    })
}
