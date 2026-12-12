//! Materialize a committed tree without checkout hooks, filters or the mutable working tree.
use crate::jobs::{lock, read_file, replace};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Stdio;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use wingwalk_bridge::BridgeError;
use wingwalk_repair::{safe_git_command, validate_rel_path};
use wingwalk_sandbox::write_private_file;

pub(crate) struct ActiveDeployment(Arc<AtomicBool>);
impl ActiveDeployment {
    pub(crate) fn begin(active: Arc<AtomicBool>) -> Result<Self, BridgeError> {
        if active.swap(true, Ordering::AcqRel) {
            return Err(BridgeError::BadRequest(
                "another deployment is running".into(),
            ));
        }
        Ok(Self(active))
    }
}
impl Drop for ActiveDeployment {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// A claim under the receipts lock serializes competing processes. A crash between
/// claim and completion leaves an uncertain outcome and must not re-run the command.
pub(crate) struct Operation {
    path: std::path::PathBuf,
    binding: String,
}

pub(crate) enum Outcome {
    Validated,
    NotStarted,
}

fn deployment_io(e: impl std::fmt::Display) -> BridgeError {
    BridgeError::Internal(format!("deployment journal: {e}"))
}

impl Operation {
    pub(crate) fn new(
        journal: &Path,
        workspace: &Path,
        id: &str,
        binding: &str,
    ) -> Result<Self, BridgeError> {
        if !digest(binding) {
            return Err(deployment_io("invalid action digest"));
        }
        let dir = journal.join("deployments");
        wingwalk_sandbox::ensure_private_dir(&dir).map_err(deployment_io)?;
        let key = wingwalk_core::crypto::sha256_hex(
            &serde_json::to_vec(&(workspace, id)).map_err(deployment_io)?,
        );
        Ok(Self {
            path: dir.join(key),
            binding: binding.to_owned(),
        })
    }

    pub(crate) fn proof(&self) -> crate::jobs::Proof {
        crate::jobs::Proof::Deployment {
            key: self.key().to_owned(),
            binding: self.binding.clone(),
        }
    }

    pub(crate) fn outcome(journal: &Path, key: &str, binding: &str) -> Option<Outcome> {
        if !digest(key) || !digest(binding) {
            return None;
        }
        let dir = journal.join("deployments");
        if !std::fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
            return None;
        }
        let operation = Self {
            path: dir.join(key),
            binding: binding.to_owned(),
        };
        let _guard = lock(&dir.join(".receipts.lock"), false).ok()??;
        let records = operation.load().ok()?;
        if records.get(key) == Some(&format!("not-started-{binding}")) {
            return Some(Outcome::NotStarted);
        }
        operation
            .check(&records)
            .ok()?
            .then_some(Outcome::Validated)
    }

    // Completed IDs must remain spent even after the human-readable job history
    // expires. Old bare action digests still mean success. A tagged digest is
    // a permanent refusal, never evidence of success.
    pub(crate) fn key(&self) -> &str {
        self.path.file_name().unwrap().to_str().unwrap()
    }

    fn dir(&self) -> &Path {
        self.path.parent().unwrap()
    }

    fn shard(&self) -> std::path::PathBuf {
        self.dir()
            .join(format!("archive-{}.json", &self.key()[..2]))
    }

    fn load(&self) -> Result<BTreeMap<String, String>, BridgeError> {
        let Some(bytes) = read_file(&self.shard(), 192 * 1024)? else {
            return Ok(BTreeMap::new());
        };
        let records: BTreeMap<String, String> =
            serde_json::from_slice(&bytes).map_err(deployment_io)?;
        if records.is_empty()
            // Older versions could overbook one command in a full shard
            // when no loose claims existed. Allow its retirement only.
            || records.len() > 1024 && !(records.len() == 1025
                && records.values().any(|v| v.starts_with("reviewed-")))
            || records
                .iter()
                .any(|(id, b)| !id.starts_with(&self.key()[..2]) || !digest(id)
                    || !digest(b.strip_prefix("reviewed-").or_else(|| b.strip_prefix("not-started-")).unwrap_or(b)))
            || serde_json::to_vec(&records).map_err(deployment_io)? != bytes
        {
            return Err(deployment_io("invalid receipt archive"));
        }
        Ok(records)
    }

    fn check(&self, records: &BTreeMap<String, String>) -> Result<bool, BridgeError> {
        if let Some(binding) = records.get(self.key()) {
            if binding.starts_with("reviewed-") || binding.starts_with("not-started-") {
                return Err(BridgeError::RetiredOperation);
            }
            if binding == &self.binding {
                return Ok(true);
            }
        } else {
            let Some(receipt) = read_file(&self.path, 128)? else {
                return Ok(false);
            };
            if receipt == format!("completed {}", self.binding).as_bytes() {
                return Ok(true);
            }
            if receipt == self.binding.as_bytes() || receipt.is_empty() {
                return Err(BridgeError::ServiceUnavailable("deployment is running or its outcome is unknown. Check the target before another attempt".into()));
            }
        }
        Err(BridgeError::Forbidden(
            "deployment ID already bound to another action".into(),
        ))
    }

    pub(crate) fn completed(&self) -> Result<bool, BridgeError> {
        let _guard = lock(&self.dir().join(".receipts.lock"), false)?;
        self.check(&self.load()?)
    }

    pub(crate) fn claim(
        &self,
        checkpoint: impl FnOnce() -> Result<(), BridgeError>,
    ) -> Result<(), BridgeError> {
        let _guard = lock(&self.dir().join(".receipts.lock"), false)?;
        let records = self.load()?;
        if self.check(&records)? {
            return Err(BridgeError::Forbidden(
                "deployment already completed".into(),
            ));
        }
        self.require_capacity(records.len())?;
        // Caller already holds the job index lock. Persist proof only after
        // admission, then publish the claim atomically before allowing spawn.
        checkpoint()?;
        replace(&self.path, self.binding.as_bytes())
    }

    fn require_capacity(&self, mut reserved: usize) -> Result<(), BridgeError> {
        // Never discard unknown outcomes to make room for new commands. Include
        // in-flight reservations when checking available space before execution.
        let mut pending = 0;
        for entry in std::fs::read_dir(self.dir())? {
            let name = entry?.file_name();
            let Some(key) = name.to_str().filter(|key| digest(key)) else {
                continue;
            };
            pending += 1;
            if key.starts_with(&self.key()[..2]) {
                reserved += 1;
            }
            if pending >= 1024 || reserved >= 1024 {
                break;
            }
        }
        if pending >= 1024 || reserved >= 1024 {
            return Err(BridgeError::ServiceUnavailable(
                "deployment receipt capacity reached. Review outstanding claims".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn complete(&self) -> Result<(), BridgeError> {
        self.archive(self.binding.clone(), false)
    }

    pub(crate) fn not_started(&self) -> Result<(), BridgeError> {
        self.archive(format!("not-started-{}", self.binding), false)
    }

    pub(crate) fn review(&self, evidence_digest: &str) -> Result<(), BridgeError> {
        if !digest(evidence_digest) {
            return Err(deployment_io("invalid deployment evidence digest"));
        }
        self.archive(format!("reviewed-{evidence_digest}"), true)
    }

    fn archive(&self, value: String, review: bool) -> Result<(), BridgeError> {
        let _guard = lock(&self.dir().join(".receipts.lock"), false)?;
        let mut records = self.load()?;
        let claim = read_file(&self.path, 128)?;
        // A legacy crash between checkpoint and claim can leave only the
        // job proof. Only explicit operator review can close that gap.
        if let Some(receipt) = &claim {
            if receipt != self.binding.as_bytes() && !(review && receipt.is_empty()) {
                return Err(deployment_io("changed deployment claim"));
            }
        } else if !review {
            return Err(deployment_io("missing deployment claim"));
        }
        if let Some(existing) = records.get(self.key()) {
            // Permit a retry after the archive was durable but the job update
            // failed. Never replace a successful or conflicting receipt.
            if !review || existing != &value {
                return Err(deployment_io("conflicting deployment receipt"));
            }
        } else {
            if claim.is_none() {
                self.require_capacity(records.len())?;
            }
            if records.len() >= 1024 && !(review && records.len() == 1024 && claim.is_some()) {
                return Err(deployment_io("deployment receipt archive full"));
            }
            records.insert(self.key().to_owned(), value);
            // A crash between these writes leaves both copies. The archive is
            // authoritative and a repeated request still cannot run the command.
            replace(
                &self.shard(),
                &serde_json::to_vec(&records).map_err(deployment_io)?,
            )?;
        }
        if claim.is_some() {
            std::fs::remove_file(&self.path)?;
        }
        self.sync()
    }

    fn sync(&self) -> Result<(), BridgeError> {
        #[cfg(unix)]
        std::fs::File::open(self.path.parent().unwrap())
            .and_then(|f| f.sync_all())
            .map_err(deployment_io)?;
        Ok(())
    }
}

fn digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn oid(s: &str) -> bool {
    matches!(s.len(), 40 | 64) && s.bytes().all(|c| c.is_ascii_hexdigit())
}

pub(crate) fn head_tree(root: &Path) -> Option<String> {
    let result = safe_git_command(root)
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_NO_LAZY_FETCH", "1")
        .args(["rev-parse", "--verify", "HEAD^{tree}"])
        .output()
        .ok()?;
    let id = std::str::from_utf8(&result.stdout).ok()?.trim();
    (result.status.success() && oid(id)).then(|| id.to_owned())
}

pub(crate) async fn materialize(root: &Path, tree: &str, dest: &Path) -> Result<(), BridgeError> {
    tokio::time::timeout(Duration::from_secs(60), read_tree(root, tree, dest))
        .await
        .map_err(|_| BridgeError::ServiceUnavailable("Git snapshot timed out".into()))?
        .map_err(|e| BridgeError::Forbidden(format!("unable to prepare committed tree: {e}")))
}

async fn read_tree(root: &Path, tree: &str, dest: &Path) -> std::io::Result<()> {
    use std::io::Error;
    if !oid(tree) {
        return Err(Error::other("invalid tree id"));
    }
    let git = || {
        let mut cmd = tokio::process::Command::from(safe_git_command(root));
        cmd.env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_NO_LAZY_FETCH", "1")
            .kill_on_drop(true)
            .stderr(Stdio::null())
            .stdout(Stdio::piped());
        cmd
    };
    let mut list = git()
        .args(["ls-tree", "-rz", "--full-tree", tree])
        .spawn()?;
    let mut listing = Vec::new();
    const LIMIT: u64 = 16 * 1024 * 1024;
    list.stdout
        .take()
        .unwrap()
        .take(LIMIT + 1)
        .read_to_end(&mut listing)
        .await?;
    if listing.len() as u64 > LIMIT || !list.wait().await?.success() {
        return Err(Error::other("tree listing failed or too large"));
    }
    std::fs::create_dir(dest)?;
    let mut blobs = git()
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .spawn()?;
    let mut input = blobs.stdin.take().unwrap();
    let mut output = BufReader::new(blobs.stdout.take().unwrap());
    let invalid = || Error::other("unsupported Git entry or object size");
    let mut remaining = 512 * 1024 * 1024usize;
    for line in listing.split(|b| *b == 0).filter(|l| !l.is_empty()) {
        let (header, path) = std::str::from_utf8(line)
            .map_err(|_| invalid())?
            .split_once('\t')
            .ok_or_else(invalid)?;
        let mut parts = header.split(' ');
        let mode = parts.next().ok_or_else(invalid)?;
        if !matches!(mode, "100644" | "100755") || parts.next() != Some("blob") {
            return Err(invalid());
        }
        let id = parts.next().filter(|v| oid(v)).ok_or_else(invalid)?;
        if path
            .split('/')
            .any(|p| p.is_empty() || p == "." || p.eq_ignore_ascii_case(".git"))
        {
            return Err(invalid());
        }
        validate_rel_path(Path::new(path)).map_err(|_| invalid())?;
        input.write_all(format!("{id}\n").as_bytes()).await?;
        let mut meta = String::new();
        output.read_line(&mut meta).await?;
        let size = meta
            .trim()
            .strip_prefix(&format!("{id} blob "))
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|n| *n <= 64 * 1024 * 1024)
            .ok_or_else(invalid)?;
        remaining = remaining.checked_sub(size).ok_or_else(invalid)?;
        let mut bytes = vec![0; size];
        output.read_exact(&mut bytes).await?;
        if output.read_u8().await? != b'\n' {
            return Err(invalid());
        }
        let file = dest.join(path);
        std::fs::create_dir_all(file.parent().unwrap())?;
        write_private_file(&file, &bytes).map_err(Error::other)?;
        #[cfg(unix)]
        if mode == "100755" {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    drop(input);
    if !blobs.wait().await?.success() {
        return Err(invalid());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn deployment_claim_prevents_duplicate_and_ambiguous_retries() {
        let temp = wingwalk_sandbox::EphemeralSandbox::new("deploy-receipt").unwrap();
        let open = |binding: &str| {
            let binding = wingwalk_core::crypto::sha256_hex(binding.as_bytes());
            Operation::new(temp.path(), temp.path(), "test-operation-id", &binding).unwrap()
        };
        let first = open("original");
        assert!(!first.completed().unwrap());
        first.claim(|| Ok(())).unwrap();
        assert!(open("original").claim(|| Ok(())).is_err());
        assert!(open("original").completed().is_err());
        first.complete().unwrap();
        assert!(open("original").completed().unwrap());
        assert!(open("changed").completed().is_err());
        assert!(!first.path.exists());
        assert!(first.claim(|| Ok(())).is_err());
        // A partial replacement or damaged archive must never authorize a rerun.
        std::fs::write(first.shard(), b"{").unwrap();
        assert!(first.claim(|| Ok(())).is_err());
        assert!(!first.path.exists());
    }

    #[test]
    fn full_shard_without_loose_claims_refuses_before_checkpoint_and_keeps_old_receipts() {
        let temp = wingwalk_sandbox::EphemeralSandbox::new("deploy-capacity").unwrap();
        let op = Operation::new(
            temp.path(),
            temp.path(),
            "operation-capacity",
            &"a".repeat(64),
        )
        .unwrap();
        let prefix = &op.key()[..2];
        let records: BTreeMap<_, _> = (0..1024)
            .map(|n| (format!("{prefix}{n:062x}"), "b".repeat(64)))
            .collect();
        let bytes = serde_json::to_vec(&records).unwrap();
        replace(&op.shard(), &bytes).unwrap();
        assert!(matches!(
            op.claim(|| panic!("full shard checkpointed")),
            Err(BridgeError::ServiceUnavailable(_))
        ));
        assert!(!op.path.exists());
        assert_eq!(std::fs::read(op.shard()).unwrap(), bytes);
        // A legacy command may already have claimed this full shard. Close
        // it once without dropping any of the earlier successful receipts.
        write_private_file(&op.path, op.binding.as_bytes()).unwrap();
        op.review(&"c".repeat(64)).unwrap();
        let retired = op.load().unwrap();
        assert!(records.iter().all(|(k, v)| retired.get(k) == Some(v)));
        assert!(matches!(op.completed(), Err(BridgeError::RetiredOperation)));
    }

    #[test]
    fn operator_review_cannot_override_success_or_a_different_claim() {
        let temp = wingwalk_sandbox::EphemeralSandbox::new("deploy-history").unwrap();
        let op = Operation::new(
            temp.path(),
            temp.path(),
            "operation-history",
            &"b".repeat(64),
        )
        .unwrap();
        for receipt in [format!("completed {}", op.binding), "c".repeat(64)] {
            replace(&op.path, receipt.as_bytes()).unwrap();
            assert!(op.review(&"d".repeat(64)).is_err());
            assert_eq!(std::fs::read(&op.path).unwrap(), receipt.as_bytes());
        }
        replace(&op.path, op.binding.as_bytes()).unwrap();
        op.complete().unwrap();
        assert!(op.review(&"d".repeat(64)).is_err());
        assert!(op.completed().unwrap());
    }

    #[tokio::test]
    async fn only_materializes_approved_tree() {
        let temp = wingwalk_sandbox::EphemeralSandbox::new("deploy-test").unwrap();
        let root = temp.path().join("repo");
        std::fs::create_dir(&root).unwrap();
        for args in [
            &["init", "-q"][..],
            &["config", "user.name", "test"],
            &["config", "user.email", "test@example.invalid"],
        ] {
            assert!(
                safe_git_command(&root)
                    .args(args)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        std::fs::write(root.join("file"), b"approved").unwrap();
        assert!(
            safe_git_command(&root)
                .args(["add", "file"])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            safe_git_command(&root)
                .args(["commit", "-qm", "fixture"])
                .status()
                .unwrap()
                .success()
        );
        let approved = head_tree(&root).unwrap();
        std::fs::write(root.join("file"), b"edited").unwrap();
        std::fs::write(root.join("extra"), b"private").unwrap();
        let target = temp.path().join("snapshot");
        materialize(&root, &approved, &target).await.unwrap();
        assert_eq!(std::fs::read(target.join("file")).unwrap(), b"approved");
        assert!(!target.join("extra").exists());
    }
}
