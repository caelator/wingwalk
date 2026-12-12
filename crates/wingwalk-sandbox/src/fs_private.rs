#![forbid(unsafe_code)]

use crate::error::{Result, SandboxError};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use wingwalk_core::crypto::random_hex;

/// Maximum byte size allowed for a single staged visual attachment (`16 MiB`).
pub const MAX_STAGED_IMAGE_BYTES: usize = 16 * 1024 * 1024;

#[cfg(unix)]
fn is_eloop(err: &std::io::Error) -> bool {
    err.raw_os_error() == Some(libc::ELOOP)
}

#[cfg(unix)]
fn open_dir_nofollow(path: &Path) -> Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(path)
        .map_err(|e| {
            if is_eloop(&e) || e.raw_os_error() == Some(libc::ENOTDIR) {
                SandboxError::PolicyViolation(format!(
                    "refusing non-directory or symlinked private directory: {}",
                    path.display()
                ))
            } else {
                SandboxError::Io(e)
            }
        })?;
    let meta = file.metadata()?;
    if !meta.is_dir() {
        return Err(SandboxError::PolicyViolation(format!(
            "refusing non-directory private path: {}",
            path.display()
        )));
    }
    Ok(file)
}

#[cfg(unix)]
fn open_regular_file_nofollow(path: &Path, label: &str) -> Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| {
            if is_eloop(&e) {
                SandboxError::PolicyViolation(format!(
                    "refusing symlinked {label}: {}",
                    path.display()
                ))
            } else {
                SandboxError::Io(e)
            }
        })?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(SandboxError::PolicyViolation(format!(
            "refusing non-regular {label}: {}",
            path.display()
        )));
    }
    Ok(file)
}

fn has_valid_image_magic(ext: &str, bytes: &[u8]) -> bool {
    match ext {
        "png" => bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
        "jpg" | "jpeg" => bytes.starts_with(&[0xFF, 0xD8, 0xFF]),
        "webp" => bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP",
        _ => false,
    }
}

/// Resolves the current user's home directory from `HOME` or `USERPROFILE`.
#[must_use]
pub fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

#[cfg(unix)]
fn create_dir_0700(path: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(path)?;
    Ok(())
}

#[cfg(not(unix))]
fn create_dir_0700(path: &Path) -> Result<()> {
    fs::create_dir(path)?;
    Ok(())
}

/// Ensures `path` exists as a regular non-symlink directory with `0o700` permissions on Unix.
///
/// Uses `O_NOFOLLOW | O_DIRECTORY` + `fchmod` on Unix to prevent symlink TOCTOU races.
pub fn ensure_private_dir(path: &Path) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(SandboxError::PolicyViolation(format!(
                "refusing non-directory or symlinked private directory: {}",
                path.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = open_dir_nofollow(path)?;
            dir.set_permissions(fs::Permissions::from_mode(0o700))?;
        }
        return Ok(());
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        fs::create_dir_all(parent)?;
    }
    match create_dir_0700(path) {
        Ok(()) => Ok(()),
        Err(SandboxError::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(path)?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(SandboxError::PolicyViolation(format!(
                    "refusing symlinked private directory: {}",
                    path.display()
                )));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let dir = open_dir_nofollow(path)?;
                dir.set_permissions(fs::Permissions::from_mode(0o700))?;
            }
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// Creates a fresh `0o700` directory under `base` with a CSPRNG suffix using atomic creation.
pub fn create_private_dir_unique(base: &Path, prefix: &str) -> Result<PathBuf> {
    if !base.exists() {
        fs::create_dir_all(base)?;
    }
    for _ in 0..8 {
        let dir = base.join(format!("wingwalk-{prefix}-{}", random_hex(16)));
        match create_dir_0700(&dir) {
            Ok(()) => {
                let meta = fs::symlink_metadata(&dir)?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(SandboxError::PolicyViolation(format!(
                        "created sandbox directory is not a regular directory: {}",
                        dir.display()
                    )));
                }
                return Ok(dir);
            }
            Err(SandboxError::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(SandboxError::PolicyViolation(
        "failed to allocate unique private directory".into(),
    ))
}

/// Returns a user-private `0o700` capture directory (never a predictable shared `/tmp` path).
pub fn private_capture_dir() -> Result<PathBuf> {
    let base = if let Some(xdg_runtime) = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
    {
        xdg_runtime.join("wingwalk")
    } else if let Some(home) = home_dir() {
        #[cfg(target_os = "macos")]
        {
            home.join("Library/Caches/wingwalk")
        }
        #[cfg(not(target_os = "macos"))]
        {
            std::env::var_os("XDG_CACHE_HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(".cache"))
                .join("wingwalk")
        }
    } else {
        return create_private_dir_unique(&std::env::temp_dir(), "captures");
    };

    ensure_private_dir(&base)?;
    let captures = base.join("captures");
    ensure_private_dir(&captures)?;
    Ok(captures)
}

/// Generates a unique `0o700`-parented capture file path with a CSPRNG suffix.
pub fn unique_private_capture_path(prefix: &str, ext: &str) -> Result<PathBuf> {
    let dir = private_capture_dir()?;
    let clean_ext = ext.trim_start_matches('.');
    Ok(dir.join(format!("{prefix}-{}.{clean_ext}", random_hex(12))))
}

/// Writes `bytes` exclusively (`create_new(true)`) with `0o600` permissions on Unix and `sync_all`.
pub fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_private_dir(parent)?;
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

/// Applies `0o600` permissions via an `O_NOFOLLOW` open handle on an existing regular non-symlink
/// file on Unix.
pub fn set_private_file_permissions(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let file = open_regular_file_nofollow(path, "private file")?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Disposable `0o700` temp directory isolated per AI CLI or verify invocation, deleted on `Drop`.
#[derive(Debug)]
pub struct EphemeralSandbox {
    path: PathBuf,
    #[cfg(unix)]
    _lease: crate::job_dir::Lease,
}

impl EphemeralSandbox {
    /// Creates a fresh empty `0o700` directory inside `std::env::temp_dir()` with isolated
    /// `home/`, `home/.config/`, `tmp/`, and `images/` subdirectories.
    pub fn new(prefix: &str) -> Result<Self> {
        let base = std::env::temp_dir();
        #[cfg(unix)]
        let sb = {
            let lease = crate::job_dir::Lease::create(&base, prefix)?;
            Self {
                path: lease.path(),
                _lease: lease,
            }
        };
        #[cfg(not(unix))]
        let sb = Self {
            path: create_private_dir_unique(&base, prefix)?,
        };
        ensure_private_dir(&sb.home_path())?;
        ensure_private_dir(&sb.home_path().join(".config"))?;
        ensure_private_dir(&sb.tmp_path())?;
        ensure_private_dir(&sb.images_path())?;
        Ok(sb)
    }

    /// Reclaim only this user's job directories with a valid unlocked lease
    /// whose owner has exited. Unmarked directories from older versions are left alone.
    /// Always supply the current workspace and journal to protect active project files.
    pub fn prune_orphans(protected: &[&Path]) -> Result<usize> {
        #[cfg(unix)]
        return crate::job_dir::prune(&std::env::temp_dir(), protected);
        #[cfg(not(unix))]
        {
            let _ = protected;
            Ok(0)
        }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub fn home_path(&self) -> PathBuf {
        self.path.join("home")
    }

    #[must_use]
    pub fn tmp_path(&self) -> PathBuf {
        self.path.join("tmp")
    }

    #[must_use]
    pub fn images_path(&self) -> PathBuf {
        self.path.join("images")
    }

    /// Copies validated regular non-symlink image files into `images/` with `0o600` permissions.
    ///
    /// Enforces `O_NOFOLLOW`, `fstat` regular-file check, `MAX_STAGED_IMAGE_BYTES` (`16 MiB`) size
    /// bound, and strict PNG/JPEG/WEBP magic-byte verification.
    pub fn stage_images(&self, image_paths: &[PathBuf]) -> Result<Vec<PathBuf>> {
        let images_dir = self.images_path();
        ensure_private_dir(&images_dir)?;
        let mut staged = Vec::new();
        for (idx, src) in image_paths.iter().enumerate() {
            let Ok(lmeta) = fs::symlink_metadata(src) else {
                continue;
            };
            if lmeta.file_type().is_symlink() || !lmeta.is_file() {
                return Err(SandboxError::PolicyViolation(format!(
                    "refusing non-regular or symlinked visual attachment: {}",
                    src.display()
                )));
            }
            let ext = src
                .extension()
                .and_then(|e| e.to_str())
                .map(str::to_ascii_lowercase)
                .unwrap_or_default();
            if !matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "webp") {
                return Err(SandboxError::PolicyViolation(format!(
                    "refusing non-image attachment `{}`",
                    src.display()
                )));
            }
            #[cfg(unix)]
            let file = open_regular_file_nofollow(src, "visual attachment")?;
            #[cfg(not(unix))]
            let file = fs::File::open(src)?;
            let fmeta = file.metadata()?;
            if !fmeta.is_file() {
                return Err(SandboxError::PolicyViolation(format!(
                    "refusing non-regular visual attachment: {}",
                    src.display()
                )));
            }
            if fmeta.len() > MAX_STAGED_IMAGE_BYTES as u64 {
                return Err(SandboxError::PolicyViolation(format!(
                    "visual attachment `{}` exceeds {} byte limit",
                    src.display(),
                    MAX_STAGED_IMAGE_BYTES
                )));
            }
            let mut bytes = Vec::with_capacity((fmeta.len() as usize).min(64 * 1024));
            file.take((MAX_STAGED_IMAGE_BYTES + 1) as u64)
                .read_to_end(&mut bytes)?;
            if bytes.len() > MAX_STAGED_IMAGE_BYTES {
                return Err(SandboxError::PolicyViolation(format!(
                    "visual attachment `{}` exceeds {} byte limit",
                    src.display(),
                    MAX_STAGED_IMAGE_BYTES
                )));
            }
            if !has_valid_image_magic(&ext, &bytes) {
                return Err(SandboxError::PolicyViolation(format!(
                    "visual attachment `{}` failed {ext} magic-byte verification",
                    src.display()
                )));
            }
            let dst = images_dir.join(format!("img-{idx}-{}.{ext}", random_hex(8)));
            write_private_file(&dst, &bytes)?;
            staged.push(dst);
        }
        Ok(staged)
    }
}

#[cfg(not(unix))]
impl Drop for EphemeralSandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}
