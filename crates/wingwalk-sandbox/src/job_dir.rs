#![forbid(unsafe_code)]

//! A job can write to its payload directory, never to the sibling owner file.
//! Hold a separate open file description until deletion finishes. Kernel release
//! on process exit allows crash cleanup without an age cutoff for active jobs.

use crate::error::{Result, SandboxError};
use crate::fs_private::{create_private_dir_unique, ensure_private_dir};
use rustix::fs::{FlockOperation, flock};
use rustix::process::{Pid, geteuid, test_kill_process};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const MARKER: &str = ".wingwalk-lease";
const PAYLOAD: &str = "data";

#[derive(Debug)]
pub(crate) struct Lease {
    root: PathBuf,
    marker: File,
}

fn valid_prefix(prefix: &str) -> bool {
    (1..=64).contains(&prefix.len())
        && prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn private_directory(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .is_ok_and(|m| m.is_dir() && m.uid() == geteuid().as_raw() && m.mode() & 0o077 == 0)
}

fn open_marker(root: &Path, create: bool) -> std::io::Result<File> {
    let marker = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(create)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(root.join(MARKER))?;
    let meta = marker.metadata()?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.len() > 160
        || meta.uid() != geteuid().as_raw()
        || meta.mode() & 0o077 != 0
    {
        return Err(std::io::Error::other("invalid job owner file"));
    }
    flock(&marker, FlockOperation::NonBlockingLockExclusive)?;
    Ok(marker)
}

impl Lease {
    pub(crate) fn create(base: &Path, prefix: &str) -> Result<Self> {
        if !valid_prefix(prefix) {
            return Err(SandboxError::PolicyViolation("invalid job name".into()));
        }
        let root = create_private_dir_unique(base, &format!("job-v1-{prefix}"))?;
        let marker = open_marker(&root, true).inspect_err(|_| {
            let _ = fs::remove_dir(&root);
        })?;
        let mut lease = Self { root, marker };
        let name = lease.root.file_name().unwrap().to_string_lossy();
        writeln!(lease.marker, "{} {name}", std::process::id())?;
        lease.marker.sync_all()?;
        ensure_private_dir(&lease.path())?;
        Ok(lease)
    }

    pub(crate) fn path(&self) -> PathBuf {
        self.root.join(PAYLOAD)
    }

    fn remove(&self) -> std::io::Result<()> {
        let meta = self.marker.metadata()?;
        let path = self.root.join(MARKER);
        let current = fs::symlink_metadata(&path)?;
        if current.dev() != meta.dev()
            || current.ino() != meta.ino()
            || !private_directory(&self.root)
        {
            return Err(std::io::Error::other("job ownership changed"));
        }
        let payload = self.path();
        match fs::symlink_metadata(&payload) {
            Ok(m) if m.is_dir() && m.uid() == geteuid().as_raw() => fs::remove_dir_all(payload)?,
            Ok(_) => return Err(std::io::Error::other("invalid job directory")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        fs::remove_file(path)?;
        fs::remove_dir(&self.root)
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let _ = self.remove();
    }
}

pub(crate) fn prune(base: &Path, protected: &[&Path]) -> Result<usize> {
    let cwd = std::env::current_dir()?.canonicalize()?;
    let mut roots = Vec::new();
    for dir in protected {
        match dir.canonicalize() {
            Ok(path) => roots.push(path),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    let mut count = 0;
    for entry in fs::read_dir(base)?.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some((prefix, nonce)) = name
            .strip_prefix("wingwalk-job-v1-")
            .and_then(|s| s.rsplit_once('-'))
        else {
            continue;
        };
        if !valid_prefix(prefix)
            || nonce.len() != 32
            || !nonce.bytes().all(|c| c.is_ascii_hexdigit())
        {
            continue;
        }
        let root = entry.path();
        if !private_directory(&root) {
            continue;
        }
        let Ok(canon) = root.canonicalize() else {
            continue;
        };
        if cwd.starts_with(&canon)
            || roots
                .iter()
                .any(|r| r.starts_with(&canon) || canon.starts_with(r))
        {
            continue;
        }
        let Ok(marker) = open_marker(&root, false) else {
            continue;
        };
        let mut data = String::new();
        if (&marker).take(161).read_to_string(&mut data).is_err() {
            continue;
        }
        let Some(pid) = data
            .strip_suffix(&format!(" {name}\n"))
            .and_then(|s| s.parse::<i32>().ok())
            .filter(|p| *p > 0)
            .and_then(Pid::from_raw)
        else {
            continue;
        };
        if test_kill_process(pid) != Err(rustix::io::Errno::SRCH) {
            continue;
        }
        let owner = Lease { root, marker };
        drop(owner);
        if !entry.path().try_exists().unwrap_or(true) {
            count += 1
        }
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EphemeralSandbox;
    use std::os::unix::fs::symlink;
    use std::process::Command;

    #[test]
    fn process_exit_releases_only_the_abandoned_sandbox() {
        if std::env::var_os("WW_CRASH_SANDBOX_FIXTURE").is_some() {
            let fixture = EphemeralSandbox::new("studio-image").unwrap();
            fs::write(fixture.images_path().join("sample"), b"private image").unwrap();
            // Deliberately bypass Drop in this disposable subprocess.
            std::process::exit(73);
        }
        let fixture = EphemeralSandbox::new("sandbox-test").unwrap();
        let base = fixture.tmp_path();
        let live = Lease::create(&base, "active").unwrap();
        let active = live.path().join("input");
        fs::write(&active, b"live").unwrap();
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "job_dir::tests::process_exit_releases_only_the_abandoned_sandbox",
            ])
            .env("WW_CRASH_SANDBOX_FIXTURE", "1")
            .env("TMPDIR", &base)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(73));
        let unmarked = create_private_dir_unique(&base, "job-v1-unmarked").unwrap();
        let link = base.join("wingwalk-job-v1-link-00000000000000000000000000000000");
        symlink(&live.root, &link).unwrap();
        let recovered = fs::read_dir(&base)
            .unwrap()
            .flatten()
            .map(|e| e.path().join(PAYLOAD))
            .find(|path| path.join("images/sample").exists())
            .unwrap();
        assert_eq!(prune(&base, &[&recovered]).unwrap(), 0);
        assert_eq!(prune(&base, &[]).unwrap(), 1);
        assert_eq!(prune(&base, &[]).unwrap(), 0);
        assert!(unmarked.is_dir());
        assert!(link.is_symlink());
        assert_eq!(fs::read(&active).unwrap(), b"live");
        drop(live);
        assert!(!active.exists());
    }
}
