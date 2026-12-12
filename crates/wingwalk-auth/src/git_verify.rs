#![forbid(unsafe_code)]

//! Hardened `git` signed-HEAD verification before live promote or deploy.
//!
//! Neutralizes malicious repository `.git/config` and `.git/hooks` overrides by forcing
//! `-c core.hooksPath=/dev/null`, `-c core.fsmonitor=false`, `-c diff.external=`,
//! `-c core.pager=cat`, `-c protocol.ext.allow=never`, `-c core.sshCommand=/usr/bin/false`,
//! explicit system `gpg.ssh.program` / `gpg.openpgp.program` / `gpg.program`, disabled
//! `gpg.x509.program=/usr/bin/false`, `gpg.ssh.revocationFile=`, `safe.bareRepository=explicit`,
//! `core.attributesFile=/dev/null`, cleared `filter.lfs.{clean,smudge}`, `--no-optional-locks`,
//! scrubbed environment (`env_clear()`), fixed `PATH`, `GIT_TERMINAL_PROMPT=0`,
//! `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, pinned `head_oid` (no symbolic `HEAD`
//! TOCTOU), and a bounded execution timeout.

use crate::error::{AuthError, Result};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};
use wingwalk_core::crypto::ct_eq;

/// Maximum wall-clock timeout per `git` subprocess during signed-HEAD verification.
pub const GIT_VERIFY_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum stdout/stderr bytes captured per `git` invocation (`1 MiB`).
const MAX_GIT_OUTPUT_BYTES: u64 = 1024 * 1024;

/// Fixed safe `PATH` passed to scrubbed `git` subprocesses.
const SAFE_GIT_PATH: &str = "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin";

/// Hardened git `-c` override arguments applied to every verification invocation.
pub const HARDENED_GIT_FLAGS: &[&str] = &[
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.untrackedCache=false",
    "-c",
    "core.attributesFile=/dev/null",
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
    "-c",
    "gpg.openpgp.program=/usr/bin/gpg",
    "-c",
    "gpg.x509.program=/usr/bin/false",
    "-c",
    "gpg.ssh.revocationFile=",
    "-c",
    "safe.bareRepository=explicit",
    "-c",
    "filter.lfs.clean=",
    "-c",
    "filter.lfs.smudge=",
    "--no-optional-locks",
];

/// Cryptographic proof of a clean, signed git `HEAD` commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedHeadProof {
    pub head_oid: String,
    pub tree_oid: String,
    pub verifier_output: String,
}

fn resolve_git_binary() -> &'static str {
    for candidate in [
        "/usr/bin/git",
        "/opt/homebrew/bin/git",
        "/usr/local/bin/git",
    ] {
        if Path::new(candidate).is_file() {
            return candidate;
        }
    }
    "git"
}

fn hardened_git(workspace_root: &Path, forward_gpg_home: bool) -> Command {
    let mut cmd = Command::new(resolve_git_binary());
    cmd.current_dir(workspace_root)
        .env_clear()
        .env("PATH", SAFE_GIT_PATH)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("LC_ALL", "C")
        .args(HARDENED_GIT_FLAGS)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if forward_gpg_home {
        for key in ["HOME", "GNUPGHOME"] {
            if let Ok(val) = std::env::var(key) {
                cmd.env(key, val);
            }
        }
    }
    cmd
}

fn run_git_with_timeout(mut cmd: Command, timeout: Duration) -> Result<Output> {
    let mut child = cmd.spawn()?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let out_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(r) = stdout_pipe {
            let _ = r.take(MAX_GIT_OUTPUT_BYTES).read_to_end(&mut buf);
        }
        buf
    });
    let err_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(r) = stderr_pipe {
            let _ = r.take(MAX_GIT_OUTPUT_BYTES).read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait()? {
            Some(st) => break st,
            None => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_thread.join();
                    let _ = err_thread.join();
                    return Err(AuthError::GitVerifyFailed(format!(
                        "git verification subprocess timed out after {}s",
                        timeout.as_secs()
                    )));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    };

    let stdout = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

fn is_valid_git_oid(oid: &str) -> bool {
    matches!(oid.len(), 40 | 64) && oid.bytes().all(|b| b.is_ascii_hexdigit())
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
/// 2. A valid `HEAD` commit (resolved once to an immutable OID) whose tree OID matches
///    `expected_tree_oid` (if provided).
/// 3. A valid cryptographic signature on that exact commit OID (`git verify-commit <head_oid>`)
///    verified against `allowed_signers` (`gpg.format=ssh` when provided, or
///    `gpg.format=openpgp` with `gpg.minTrustLevel=fully` otherwise).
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
    let mut status_cmd = hardened_git(workspace_root, false);
    status_cmd.args([
        "status",
        "--porcelain=v1",
        "--untracked-files=normal",
        "--ignore-submodules=none",
    ]);
    let status_out = run_git_with_timeout(status_cmd, GIT_VERIFY_TIMEOUT)?;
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

    // 2. Resolve HEAD commit OID once, then pin all subsequent queries to that immutable OID.
    let mut head_cmd = hardened_git(workspace_root, false);
    head_cmd.args(["rev-parse", "--verify", "HEAD^{commit}"]);
    let head_out = run_git_with_timeout(head_cmd, GIT_VERIFY_TIMEOUT)?;
    if !head_out.status.success() {
        return Err(AuthError::GitVerifyFailed(format!(
            "failed to resolve HEAD: {}",
            String::from_utf8_lossy(&head_out.stderr).trim()
        )));
    }
    let head_oid = String::from_utf8_lossy(&head_out.stdout).trim().to_owned();
    if !is_valid_git_oid(&head_oid) {
        return Err(AuthError::GitVerifyFailed(format!(
            "unexpected non-hex HEAD OID: `{head_oid}`"
        )));
    }

    let mut tree_cmd = hardened_git(workspace_root, false);
    tree_cmd.args(["rev-parse", "--verify", &format!("{head_oid}^{{tree}}")]);
    let tree_out = run_git_with_timeout(tree_cmd, GIT_VERIFY_TIMEOUT)?;
    if !tree_out.status.success() {
        return Err(AuthError::GitVerifyFailed(format!(
            "failed to resolve HEAD tree OID: {}",
            String::from_utf8_lossy(&tree_out.stderr).trim()
        )));
    }
    let tree_oid = String::from_utf8_lossy(&tree_out.stdout).trim().to_owned();
    if !is_valid_git_oid(&tree_oid) {
        return Err(AuthError::GitVerifyFailed(format!(
            "unexpected non-hex tree OID: `{tree_oid}`"
        )));
    }

    if let Some(expected_tree) = expected_tree_oid
        && !ct_eq(tree_oid.as_bytes(), expected_tree.trim().as_bytes())
    {
        return Err(AuthError::GitVerifyFailed(format!(
            "HEAD tree OID mismatch: expected `{}`, got `{tree_oid}`",
            expected_tree.trim()
        )));
    }

    // 3. Cryptographically verify the pinned commit OID signature (eliminating HEAD TOCTOU).
    let mut verify_cmd = hardened_git(workspace_root, allowed_signers.is_none());
    if let Some(signers) = allowed_signers {
        let canon_signers = fs::canonicalize(signers)?;
        verify_cmd
            .args(["-c", "gpg.format=ssh"])
            .arg("-c")
            .arg(format!(
                "gpg.ssh.allowedSignersFile={}",
                canon_signers.display()
            ));
    } else {
        // Force OpenPGP with full trust so repo `.git/config` cannot flip to x509 or rogue SSH signers.
        verify_cmd.args(["-c", "gpg.format=openpgp", "-c", "gpg.minTrustLevel=fully"]);
    }
    verify_cmd.args(["verify-commit", &head_oid]);
    let verify_out = run_git_with_timeout(verify_cmd, GIT_VERIFY_TIMEOUT)?;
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
