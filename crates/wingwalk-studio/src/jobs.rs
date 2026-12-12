//! Private status records, independent of the HTTP connection. A slot lock proves
//! that a worker still exists. A timestamp or a PID alone cannot prove that.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::Read,
    path::{Path, PathBuf},
    sync::{Arc, Weak},
};
use tokio::sync::watch;
use wingwalk_bridge::{BridgeError, RequestContext, Result};
use wingwalk_core::{
    crypto::{random_hex, sha256_hex},
    now_ms,
};
use wingwalk_repair::{BackupState, JournalStore};
use wingwalk_sandbox::{ensure_private_dir, write_private_file};

const SLOTS: u8 = 16;
const HISTORY: usize = 256;
const AGE_MS: u64 = 7 * 86_400_000;
const MAX_BYTES: u64 = 512 * 1024;

fn storage(e: impl std::fmt::Display) -> BridgeError {
    BridgeError::Internal(format!("job journal: {e}"))
}

#[cfg(unix)]
pub(crate) fn lock(path: &Path, nonblocking: bool) -> Result<Option<File>> {
    use rustix::fs::{FlockOperation, OFlags, flock};
    use std::os::unix::fs::OpenOptionsExt;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(storage("invalid lock"));
    }
    let op = if nonblocking {
        FlockOperation::NonBlockingLockExclusive
    } else {
        FlockOperation::LockExclusive
    };
    match flock(&file, op) {
        Ok(()) => Ok(Some(file)),
        Err(rustix::io::Errno::WOULDBLOCK) if nonblocking => Ok(None),
        Err(e) => Err(storage(e)),
    }
}

#[cfg(not(unix))]
pub(crate) fn lock(_: &Path, _: bool) -> Result<Option<File>> {
    Err(storage("job locking unavailable on this platform"))
}

// Readers and writers share a separate stable lock across atomic replacements.
pub(crate) fn read_file(path: &Path, limit: u64) -> Result<Option<Vec<u8>>> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use rustix::fs::OFlags;
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32);
    }
    let f = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(storage(e)),
    };
    if !f.metadata()?.is_file() {
        return Err(storage("invalid record file"));
    }
    let mut bytes = Vec::new();
    f.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(storage("oversize record file"));
    }
    Ok(Some(bytes))
}

pub(crate) fn replace(path: &Path, bytes: &[u8]) -> Result<()> {
    // The caller holds the index lock. A leftover temporary file was never
    // committed. Reuse the reserved name to bound debris after repeated crashes.
    let tmp = path.with_extension("pending");
    if let Ok(meta) = fs::symlink_metadata(&tmp) {
        if !meta.is_file() {
            return Err(storage("invalid temporary record"));
        }
        fs::remove_file(&tmp)?;
    }
    write_private_file(&tmp, bytes).map_err(storage)?;
    fs::rename(tmp, path)?;
    #[cfg(unix)]
    File::open(
        path.parent()
            .ok_or_else(|| storage("invalid journal path"))?,
    )?
    .sync_all()?;
    Ok(())
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Kind {
    Explain,
    Stage,
    Approve,
    Deploy,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum State {
    Running,
    Cancelling,
    Cancelled,
    Failed,
    Interrupted,
    Uncertain,
    Succeeded,
}

/// Persist only the pointer needed to close a crash window between a domain
/// commit and acknowledgement. Never copy the action payload into the job log.
#[derive(Serialize, Deserialize)]
pub(crate) enum Proof {
    Backup(String),
    Deployment { key: String, binding: String },
}

impl Proof {
    fn outcome(&self, journal: &JournalStore) -> Option<State> {
        match self {
            Self::Backup(id) if id.starts_with("bk-") && valid_id(id) => {
                match journal.load_backup(id).ok()?.state {
                    BackupState::Applied => Some(State::Succeeded),
                    BackupState::Reverted | BackupState::Prepared => Some(State::Interrupted),
                    _ => None,
                }
            }
            Self::Deployment { key, binding }
                if crate::deploy::Operation::confirmed(journal.root_dir(), key, binding) =>
            {
                Some(State::Succeeded)
            }
            _ => None,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    id: String,
    owner: String,
    origin: String,
    kind: Kind,
    state: State,
    phase: String,
    updated: u64,
    slot: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    proof: Option<Proof>,
}

impl Record {
    fn irreversible(&self) -> bool {
        matches!(self.phase.as_str(), "applying" | "deploying")
    }
    fn cancellable(&self) -> bool {
        self.state == State::Running && !self.irreversible() && self.phase != "finalizing"
    }
    fn view(&self, local: bool) -> Value {
        json!({"operationId":self.id,"kind":self.kind,"state":self.state,"phase":self.phase,
            "updatedAtMs":self.updated,"cancellable":local && self.cancellable()})
    }
}

pub(crate) fn operation_id(body: &Value) -> Result<String> {
    match body.get("operationId") {
        None => Ok(random_hex(16)),
        Some(v) => v
            .as_str()
            .filter(|id| valid_id(id))
            .map(str::to_owned)
            .ok_or_else(|| BridgeError::BadRequest("invalid operation ID".into())),
    }
}
fn valid_id(id: &str) -> bool {
    (16..=80).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

#[derive(Default)]
pub(crate) struct Registry {
    live: HashMap<String, Weak<Job>>,
}

struct Book {
    _lock: Option<File>,
    path: PathBuf,
    rows: Vec<Record>,
}

impl Book {
    fn open(dir: &Path) -> Result<Self> {
        let guard = lock(&dir.join("index.lock"), false)?;
        let path = dir.join("records.json");
        let rows: Vec<Record> = match read_file(&path, MAX_BYTES)? {
            Some(bytes) => serde_json::from_slice(&bytes).map_err(storage)?,
            None => Vec::new(),
        };
        let mut ids = std::collections::HashSet::new();
        let mut slots = std::collections::HashSet::new();
        for r in &rows {
            if !valid_id(&r.id)
                || !ids.insert(&r.id)
                || r.owner.len() != 64
                || r.origin.len() != 64
                || r.slot.is_some() != matches!(r.state, State::Running | State::Cancelling)
                || r.slot.is_some_and(|s| s >= SLOTS || !slots.insert(s))
                || !matches!(
                    r.phase.as_str(),
                    "queued"
                        | "diagnosing"
                        | "staging"
                        | "verifying"
                        | "checking"
                        | "applying"
                        | "deploying"
                        | "finalizing"
                )
            {
                return Err(storage("invalid job history"));
            }
        }
        Ok(Self {
            _lock: guard,
            path,
            rows,
        })
    }

    fn save(&mut self) -> Result<()> {
        let now = now_ms();
        self.rows.sort_by_key(|r| std::cmp::Reverse(r.updated));
        let mut count = 0;
        self.rows.retain(|r| {
            if r.slot.is_some() || r.state == State::Uncertain {
                return true;
            }
            count += 1;
            count <= HISTORY && now.saturating_sub(r.updated) < AGE_MS
        });
        let bytes = serde_json::to_vec(&self.rows).map_err(storage)?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(storage("history full"));
        }
        replace(&self.path, &bytes)
    }

    fn recover(&mut self, dir: &Path) -> Result<()> {
        let now = now_ms();
        let mut changed = false;
        for r in &mut self.rows {
            if let Some(slot) = r.slot {
                if lock(&dir.join(format!("slot-{slot}")), true)?.is_some() {
                    r.state = if r.irreversible() {
                        State::Uncertain
                    } else {
                        State::Interrupted
                    };
                    r.slot = None;
                    r.updated = now;
                    changed = true;
                }
            } else if r.state != State::Uncertain && now.saturating_sub(r.updated) >= AGE_MS {
                changed = true;
            }
        }
        if changed {
            self.save()?
        }
        Ok(())
    }
    fn find_mut(&mut self, id: &str) -> Result<&mut Record> {
        self.rows
            .iter_mut()
            .find(|r| r.id == id)
            .ok_or_else(missing)
    }
}

fn missing() -> BridgeError {
    BridgeError::NotFound("unknown operation".into())
}
fn stopped() -> BridgeError {
    BridgeError::BadRequest("operation cancelled".into())
}

pub(crate) struct Job {
    dir: PathBuf,
    pub id: String,
    _slot: File,
    cancel: watch::Sender<bool>,
    replay_only: bool,
}

/// Keep unresolved job evidence available until the repair actor can reconcile
/// it. Normal cleanup must never age out an unacknowledged application.
pub fn preserve_job_backups(journal: &Path) -> crate::Result<Vec<File>> {
    let dir = journal.join("jobs-v1");
    let backups = journal.join("backups");
    for path in [journal, dir.as_path(), backups.as_path()] {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.is_dir() => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
            _ => return Err(storage("unsafe journal directory").into()),
        }
    }
    let book = Book::open(&dir)?;
    let mut leases = Vec::new();
    for record in book.rows {
        if let Some(Proof::Backup(id)) = record.proof {
            if !id.starts_with("bk-") || !valid_id(&id) {
                return Err(storage("invalid backup checkpoint").into());
            }
            let path = backups.join(id);
            if path.try_exists()? {
                leases.push(wingwalk_repair::gc::preserve_backup(&path)?);
            }
        }
    }
    Ok(leases)
}

impl Registry {
    pub fn busy(&self) -> bool {
        self.live.values().any(|j| j.strong_count() != 0)
    }
    pub fn open(journal: &Path) -> Result<PathBuf> {
        let dir = journal.join("jobs-v1");
        ensure_private_dir(&dir).map_err(storage)?;
        Book::open(&dir)?.recover(&dir)?;
        Ok(dir)
    }

    /// The repair actor has already recovered partial file transactions. Only
    /// settle unknown results when a matching durable commit or rollback exists.
    pub fn reconcile(dir: &Path, journal: &JournalStore) -> Result<()> {
        let mut book = Book::open(dir)?;
        let mut changed = false;
        for row in &mut book.rows {
            if row.state == State::Uncertain
                && let Some(outcome) = row.proof.as_ref().and_then(|p| p.outcome(journal))
            {
                row.state = outcome;
                row.proof = None;
                row.updated = now_ms();
                changed = true;
            }
        }
        if changed {
            book.save()?
        }
        Ok(())
    }

    pub fn begin(
        &mut self,
        dir: &Path,
        owner: String,
        origin: String,
        kind: Kind,
        id: String,
    ) -> Result<Arc<Job>> {
        self.live.retain(|_, j| j.strong_count() != 0);
        if self.live.contains_key(&id) {
            return Err(BridgeError::BadRequest("operation already active".into()));
        }
        let mut book = Book::open(dir)?;
        book.recover(dir)?;
        let mut replay_only = false;
        if let Some(old) = book.rows.iter().find(|r| r.id == id) {
            if old.owner != owner || old.kind != kind {
                return Err(BridgeError::Forbidden("operation ID in use".into()));
            }
            if old.slot.is_some() || kind != Kind::Deploy {
                return Err(BridgeError::BadRequest(
                    "operation already recorded. Check job status".into(),
                ));
            }
            // Preserve the original terminal outcome while checking its independent receipt.
            replay_only = matches!(old.state, State::Succeeded | State::Uncertain);
        }
        if !replay_only
            && matches!(kind, Kind::Deploy | Kind::Approve)
            && book
                .rows
                .iter()
                .filter(|r| r.state == State::Uncertain)
                .count()
                >= HISTORY
        {
            return Err(storage("too many unresolved operations"));
        }
        let (slot, lease) = (0..SLOTS)
            .find_map(|slot| {
                lock(&dir.join(format!("slot-{slot}")), true)
                    .transpose()
                    .map(|r| r.map(|f| (slot, f)))
            })
            .transpose()?
            .ok_or_else(|| BridgeError::TooManyRequests("all worker slots busy".into()))?;
        if !replay_only {
            book.rows.retain(|r| r.id != id);
            book.rows.insert(
                0,
                Record {
                    id: id.clone(),
                    owner,
                    origin,
                    kind,
                    state: State::Running,
                    phase: "queued".into(),
                    updated: now_ms(),
                    slot: Some(slot),
                    proof: None,
                },
            );
            book.save()?;
        }
        let (cancel, _) = watch::channel(false);
        let job = Arc::new(Job {
            dir: dir.to_owned(),
            id: id.clone(),
            _slot: lease,
            cancel,
            replay_only,
        });
        self.live.insert(id, Arc::downgrade(&job));
        Ok(job)
    }

    pub fn query(
        &self,
        dir: &Path,
        owner: &str,
        origin: &str,
        body: &Value,
        cancel: bool,
        allow_mutations: bool,
    ) -> Result<Value> {
        let mut book = Book::open(dir)?;
        book.recover(dir)?;
        let visible = |r: &Record| r.owner == owner && (r.slot.is_none() || r.origin == origin);
        let local = |r: &Record| self.live.get(&r.id).and_then(Weak::upgrade);
        let allowed = |r: &Record| allow_mutations || r.kind == Kind::Explain;
        if body.get("operationId").is_none() {
            if cancel {
                return Err(BridgeError::BadRequest("missing operation ID".into()));
            }
            let jobs: Vec<_> = book
                .rows
                .iter()
                .filter(|r| visible(r))
                .map(|r| r.view(allowed(r) && local(r).is_some()))
                .collect();
            return Ok(json!({"jobs":jobs}));
        }
        let id = operation_id(body)?;
        let r = book.find_mut(&id)?;
        if !visible(r) {
            return Err(missing());
        }
        if cancel && r.cancellable() {
            if !allowed(r) {
                return Err(BridgeError::Forbidden("mutations disabled".into()));
            }
            let job = local(r).ok_or_else(|| {
                BridgeError::ServiceUnavailable("cancel in the originating Studio process".into())
            })?;
            r.state = State::Cancelling;
            r.updated = now_ms();
            let view = r.view(false);
            book.save()?;
            job.cancel.send_replace(true);
            return Ok(view);
        }
        Ok(r.view(allowed(r) && local(r).is_some()))
    }
}

// Only the approved local shell changes port when Studio relaunches. Active
// commands additionally require the exact original origin. No bearer is saved.
pub(crate) fn scope(
    profile: &crate::ProjectProfile,
    ctx: &RequestContext,
) -> Result<(String, String)> {
    let origin = &ctx.caller_origin;
    let root = &profile.workspace_root;
    let explicit = profile.config.bridge.allow_origins.iter().any(|allowed| {
        allowed
            .trim()
            .trim_end_matches('/')
            .eq_ignore_ascii_case(origin)
    });
    let stable = origin
        .rsplit_once(':')
        .filter(|(host, port)| {
            !explicit
                && matches!(
                    *host,
                    "http://localhost" | "http://127.0.0.1" | "http://[::1]"
                )
                && port.parse::<u16>().is_ok()
        })
        .map_or(origin.as_str(), |(host, _)| host);
    let owner = sha256_hex(
        &serde_json::to_vec(&(root.canonicalize()?, stable, &ctx.site, &ctx.key_id))
            .map_err(storage)?,
    );
    Ok((owner, sha256_hex(origin.as_bytes())))
}

impl Job {
    pub fn advance(&self, phase: &str) -> Result<()> {
        if self.replay_only {
            return Err(storage("receipt required for recorded operation"));
        }
        let mut book = Book::open(&self.dir)?;
        let r = book.find_mut(&self.id)?;
        if !r.cancellable() {
            return Err(stopped());
        }
        r.phase = phase.into();
        r.updated = now_ms();
        book.save()
    }

    pub fn checkpoint(&self, proof: Proof) -> Result<()> {
        if self.replay_only {
            return Err(storage("receipt required for recorded operation"));
        }
        let mut book = Book::open(&self.dir)?;
        let r = book.find_mut(&self.id)?;
        if r.state != State::Running || r.irreversible() {
            return Err(stopped());
        }
        r.phase = match (&proof, r.kind) {
            (Proof::Backup(_), Kind::Approve) => "applying",
            (Proof::Deployment { .. }, Kind::Deploy) => "deploying",
            _ => return Err(storage("unexpected checkpoint")),
        }
        .into();
        r.proof = Some(proof);
        r.updated = now_ms();
        book.save()
    }

    pub async fn interruptible<T>(
        &self,
        action: impl std::future::Future<Output = Result<T>>,
    ) -> Result<T> {
        tokio::select! {
            biased;
            _=self.cancelled()=>Err(stopped()),
            value=action=>value,
        }
    }

    pub async fn cancelled(&self) {
        let mut rx = self.cancel.subscribe();
        let _ = rx.wait_for(|v| *v).await;
    }

    /// Forward either the workspace lease cancellation or a user cancellation.
    pub fn combined(&self, mut lease: watch::Receiver<bool>) -> watch::Receiver<bool> {
        let mut job = self.cancel.subscribe();
        let (tx, rx) = watch::channel(*lease.borrow() || *job.borrow());
        tokio::spawn(async move {
            tokio::select! {
                _=tx.closed()=>return,
                _=job.wait_for(|v|*v)=>{},
                _=lease.wait_for(|v|*v)=>{},
            }
            tx.send_replace(true);
        });
        rx
    }

    pub fn finish(&self, result: &mut Result<Value>) -> Result<()> {
        let mut book = Book::open(&self.dir)?;
        let r = book.find_mut(&self.id)?;
        if self.replay_only && result.is_err() {
            return Ok(());
        }
        r.state = if result.is_ok() {
            State::Succeeded
        } else if r.state == State::Cancelling {
            State::Cancelled
        } else if r.irreversible() {
            State::Uncertain
        } else {
            State::Failed
        };
        r.updated = now_ms();
        if r.state != State::Uncertain {
            r.proof = None;
        }
        r.slot = None;
        if let Ok(Value::Object(obj)) = result {
            obj.insert("operationId".into(), json!(self.id));
        }
        book.save()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wingwalk_sandbox::EphemeralSandbox;

    fn setup() -> (EphemeralSandbox, PathBuf, Registry) {
        let temp = EphemeralSandbox::new("job-tests").unwrap();
        let dir = Registry::open(temp.path()).unwrap();
        (temp, dir, Registry::default())
    }
    fn start(reg: &mut Registry, dir: &Path, kind: Kind, id: &str) -> Result<Arc<Job>> {
        reg.begin(dir, "a".repeat(64), "b".repeat(64), kind, id.to_owned())
    }
    fn lookup(reg: &Registry, dir: &Path, id: &str, cancel: bool) -> Value {
        reg.query(
            dir,
            &"a".repeat(64),
            &"b".repeat(64),
            &json!({"operationId":id}),
            cancel,
            true,
        )
        .unwrap()
    }

    #[tokio::test]
    async fn cancellation_is_scoped_and_cannot_cross_the_commit_boundary() {
        let (_temp, dir, mut registry) = setup();
        let id = "requested-job-0001";
        let job = start(&mut registry, &dir, Kind::Approve, id).unwrap();
        job.advance("verifying").unwrap();
        let input = json!({"operationId":id});
        assert!(
            registry
                .query(&dir, &"a".repeat(64), "different", &input, true, true)
                .is_err()
        );
        assert!(
            registry
                .query(&dir, "different", &"b".repeat(64), &input, true, true)
                .is_err()
        );
        assert!(
            registry
                .query(&dir, &"a".repeat(64), &"b".repeat(64), &input, true, false)
                .is_err()
        );
        assert!(start(&mut Registry::default(), &dir, Kind::Approve, id).is_err());
        assert_eq!(lookup(&registry, &dir, id, true)["state"], "cancelling");
        tokio::time::timeout(std::time::Duration::from_secs(1), job.cancelled())
            .await
            .unwrap();
        assert!(job.advance("applying").is_err());
        job.finish(&mut Err(stopped())).unwrap();
        assert_eq!(lookup(&registry, &dir, id, false)["state"], "cancelled");
        let id = "requested-job-0002";
        let job = start(&mut registry, &dir, Kind::Approve, id).unwrap();
        job.advance("applying").unwrap();
        let after = lookup(&registry, &dir, id, true);
        assert_eq!(after["state"], "running");
        assert_eq!(after["cancellable"], false);
        job.finish(&mut Ok(json!({"secret":"not persisted"})))
            .unwrap();
        assert_eq!(lookup(&registry, &dir, id, false)["state"], "succeeded");
        assert!(
            !fs::read_to_string(dir.join("records.json"))
                .unwrap()
                .contains("secret")
        );
    }

    #[test]
    fn only_abandoned_workers_are_recovered_and_unknown_results_are_preserved() {
        let (temp, dir, mut first) = setup();
        let mut second = Registry::default();
        let a = "operation-abandoned";
        let b = "operation-inflight";
        let c = "operation-ongoing";
        let explain = start(&mut first, &dir, Kind::Explain, a).unwrap();
        let deploy = start(&mut first, &dir, Kind::Deploy, b).unwrap();
        deploy.advance("deploying").unwrap();
        let stage = start(&mut first, &dir, Kind::Stage, c).unwrap();
        drop((explain, deploy));
        Registry::open(temp.path()).unwrap();
        assert_eq!(lookup(&second, &dir, a, false)["state"], "interrupted");
        assert_eq!(lookup(&second, &dir, b, false)["state"], "uncertain");
        assert_eq!(lookup(&second, &dir, c, false)["state"], "running");
        assert_eq!(lookup(&second, &dir, c, false)["cancellable"], false);
        let retry = start(&mut second, &dir, Kind::Deploy, b).unwrap();
        assert!(retry.advance("deploying").is_err());
        retry.finish(&mut Err(stopped())).unwrap();
        assert_eq!(lookup(&second, &dir, b, false)["state"], "uncertain");
        stage.finish(&mut Ok(json!({}))).unwrap();
        let mut book = Book::open(&dir).unwrap();
        for r in &mut book.rows {
            r.updated = 0;
        }
        book.save().unwrap();
        assert_eq!(book.rows.len(), 1);
        assert_eq!(book.rows[0].id, b);
    }

    #[test]
    fn a_domain_receipt_can_finish_an_abandoned_job_but_a_claim_cannot() {
        let (temp, dir, mut registry) = setup();
        let journal =
            JournalStore::open(temp.path(), Arc::new(wingwalk_core::SystemClock)).unwrap();
        let mut operations = Vec::new();
        for id in ["operation-committed", "operation-unknown"] {
            let op = crate::deploy::Operation::new(
                temp.path(),
                temp.path(),
                id,
                &sha256_hex(id.as_bytes()),
            )
            .unwrap();
            let job = start(&mut registry, &dir, Kind::Deploy, id).unwrap();
            job.checkpoint(op.proof()).unwrap();
            op.claim().unwrap();
            operations.push(op);
        }
        operations[0].complete().unwrap();
        Registry::open(temp.path()).unwrap();
        Registry::reconcile(&dir, &journal).unwrap();
        assert_eq!(
            lookup(&registry, &dir, "operation-committed", false)["state"],
            "succeeded"
        );
        assert_eq!(
            lookup(&registry, &dir, "operation-unknown", false)["state"],
            "uncertain"
        );
    }

    #[test]
    fn uncertain_backup_is_protected_until_its_manifest_is_reconciled() {
        let (temp, dir, mut registry) = setup();
        let journal =
            JournalStore::open(temp.path(), Arc::new(wingwalk_core::SystemClock)).unwrap();
        let root = temp.path().join("project");
        fs::create_dir(&root).unwrap();
        let manifest = journal
            .create_streaming_backup("session:sample", 7, &root, &[], &sha256_hex(b"fixture"))
            .unwrap();
        let id = "operation-approval";
        let job = start(&mut registry, &dir, Kind::Approve, id).unwrap();
        job.checkpoint(Proof::Backup(manifest.backup_id.clone()))
            .unwrap();
        drop(job);
        let leases = preserve_job_backups(temp.path()).unwrap();
        assert_eq!(leases.len(), 1);
        Registry::open(temp.path()).unwrap();
        assert_eq!(lookup(&registry, &dir, id, false)["state"], "uncertain");
        journal.record_applied_state(&manifest.backup_id).unwrap();
        Registry::reconcile(&dir, &journal).unwrap();
        assert_eq!(lookup(&registry, &dir, id, false)["state"], "succeeded");
        assert!(preserve_job_backups(temp.path()).unwrap().is_empty());
    }

    #[test]
    fn limits_retain_running_jobs_and_corruption_stops_admission() {
        let (_temp, dir, mut registry) = setup();
        let jobs: Vec<_> = (0..SLOTS)
            .map(|_| start(&mut registry, &dir, Kind::Stage, &random_hex(16)).unwrap())
            .collect();
        assert!(matches!(
            start(&mut registry, &dir, Kind::Stage, &random_hex(16)),
            Err(BridgeError::TooManyRequests(_))
        ));
        let mut book = Book::open(&dir).unwrap();
        for _ in 0..=HISTORY {
            book.rows.push(Record {
                id: random_hex(16),
                owner: "a".repeat(64),
                origin: "b".repeat(64),
                kind: Kind::Explain,
                state: State::Succeeded,
                phase: "finalizing".into(),
                updated: now_ms(),
                slot: None,
                proof: None,
            });
        }
        book.save().unwrap();
        assert_eq!(book.rows.len(), HISTORY + jobs.len());
        drop(book);
        drop(jobs);
        fs::write(dir.join("records.json"), b"[").unwrap();
        assert!(start(&mut registry, &dir, Kind::Stage, &random_hex(16)).is_err());
        assert_eq!(fs::read(dir.join("records.json")).unwrap(), b"[");
    }
}
