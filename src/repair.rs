use crate::council::CouncilBackend;
use crate::council::PatchRequest;
use crate::sandbox::{run_command_captured, sanitize_text, scrubbed_command};
use crate::subject::{
    CalloutSubject, DefaultCanonicalizer, Diagnosis, ExplainRequest, ProblemCanonicalizer,
    RepairPhase, RepairProgress, RoutingMode,
};
use crate::{Error, Result};
use chrono::Utc;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

/// Optional macOS `.app` bundle installation & ad-hoc codesign target.
#[derive(Clone, Debug)]
pub struct MacOsBundleTarget {
    /// Relative path from `workspace_root/target/release/` (or explicit binary path) to copy from.
    pub built_binary: PathBuf,
    /// Destination binary inside the `.app` bundle (e.g. `/Applications/MyApp.app/Contents/MacOS/MyApp`).
    pub bundle_binary: PathBuf,
    /// Root `.app` bundle directory to codesign (`codesign --force --sign -`).
    pub app_bundle: PathBuf,
}

/// Guardrails controlling how [`WingwalkRuntime`] applies patches, validates builds, and relaunches.
#[derive(Clone, Debug)]
pub struct RepairPolicy {
    /// Root directory of the Rust workspace that self-repair patches target.
    pub workspace_root: PathBuf,
    /// Allowed file extensions (lowercase, without dot) that a patch may create or modify.
    ///
    /// Any modified/created file outside this allowlist triggers [`Error::PolicyViolation`] and
    /// deletes newly created disallowed files. Defaults to `["rs", "toml"]`.
    pub allowed_extensions: Vec<String>,
    /// Run `cargo test` inside `workspace_root` after patching.
    pub verify_tests: bool,
    /// Optional `cargo` test arguments (defaults to `["test"]`).
    pub test_args: Vec<String>,
    /// Run `cargo build --release` (or custom args) after tests pass.
    pub build_release: bool,
    /// Optional `cargo` build arguments (defaults to `["build", "--release"]`).
    pub build_args: Vec<String>,
    /// Optional macOS `.app` bundle deploy & ad-hoc codesign step (`rm -f` + `cp` + `codesign --force --sign -`).
    pub macos_bundle: Option<MacOsBundleTarget>,
    /// Whether `RepairPolicy` actually runs external `cargo` commands (set `false` in dry-run/sim tests).
    pub execute_cargo: bool,
    /// Whether to spawn a detached relaunch and exit the current process when a rebuild succeeds.
    pub auto_relaunch: bool,
}

impl RepairPolicy {
    /// Creates a standard Rust workspace repair policy with `["rs", "toml"]` extension guard.
    #[must_use]
    pub fn new(workspace_root: impl Into<PathBuf>) -> Self {
        Self {
            workspace_root: workspace_root.into(),
            allowed_extensions: vec!["rs".into(), "toml".into()],
            verify_tests: true,
            test_args: vec!["test".into()],
            build_release: true,
            build_args: vec!["build".into(), "--release".into()],
            macos_bundle: None,
            execute_cargo: true,
            auto_relaunch: true,
        }
    }

    /// Creates a dry-run policy that checks extension rules without running `cargo` or exiting.
    #[must_use]
    pub fn dry_run(workspace_root: impl Into<PathBuf>) -> Self {
        Self {
            execute_cargo: false,
            auto_relaunch: false,
            ..Self::new(workspace_root)
        }
    }
}

/// Snapshot of modification times for source files inside `root`, used to detect AI edits.
#[must_use]
pub fn snapshot_file_mtimes(root: &Path) -> BTreeMap<PathBuf, SystemTime> {
    let mut map = BTreeMap::new();
    collect_mtimes(root, root, &mut map);
    map
}

fn collect_mtimes(root: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, SystemTime>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == "target" || name_str == ".git" || name_str == "node_modules" {
            continue;
        }
        if path.is_dir() {
            collect_mtimes(root, &path, out);
        } else if let Ok(meta) = entry.metadata()
            && let Ok(mtime) = meta.modified()
            && let Ok(rel) = path.strip_prefix(root)
        {
            out.insert(rel.to_path_buf(), mtime);
        }
    }
}

/// Returns relative paths of files that were created or modified between `before` and `after`.
#[must_use]
pub fn diff_modified_files(
    before: &BTreeMap<PathBuf, SystemTime>,
    after: &BTreeMap<PathBuf, SystemTime>,
) -> Vec<String> {
    let mut changed = Vec::new();
    for (rel, mtime) in after {
        let modified = match before.get(rel) {
            None => true,
            Some(prev) => prev != mtime,
        };
        if modified {
            changed.push(rel.to_string_lossy().into_owned());
        }
    }
    changed
}

/// Enforces `allowed_extensions` against all modified/created files.
///
/// Newly created files with disallowed extensions are deleted immediately before returning an error.
pub fn enforce_extension_policy(
    workspace_root: &Path,
    before: &BTreeMap<PathBuf, SystemTime>,
    touched: &[String],
    allowed_extensions: &[String],
) -> Result<()> {
    let allowed: BTreeSet<String> = allowed_extensions
        .iter()
        .map(|s| s.trim_start_matches('.').to_ascii_lowercase())
        .collect();

    for rel_str in touched {
        let rel = Path::new(rel_str);
        let ext = rel
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        if !allowed.contains(&ext) {
            if !before.contains_key(rel) {
                let _ = fs::remove_file(workspace_root.join(rel));
            }
            return Err(Error::PolicyViolation(format!(
                "blocked disallowed file `{rel_str}` (allowed extensions: {})",
                allowed.into_iter().collect::<Vec<_>>().join(", ")
            )));
        }
    }
    Ok(())
}

/// Atomically installs a compiled binary via `rm -f` before `cp` and ad-hoc signs on macOS.
///
/// Unlinking first avoids Apple Silicon kernel vnode-cache signature invalidation (`EXC_BAD_ACCESS`).
pub fn install_and_codesign_binary(src: &Path, dst: &Path, sign_target: &Path) -> Result<()> {
    if !src.is_file() {
        return Err(Error::SignOrInstall(format!(
            "built binary not found: {}",
            src.display()
        )));
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    if dst.exists() {
        fs::remove_file(dst)?;
    }
    fs::copy(src, dst)?;

    #[cfg(target_os = "macos")]
    {
        let status = std::process::Command::new("/usr/bin/codesign")
            .args(["--force", "--sign", "-"])
            .arg(sign_target)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()?;
        if !status.status.success() {
            return Err(Error::SignOrInstall(format!(
                "codesign failed: {}",
                String::from_utf8_lossy(&status.stderr)
            )));
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = sign_target;

    Ok(())
}

/// Spawns a detached relaunch of `app_bundle` (macOS) or the current executable after a 650ms grace delay.
pub fn relaunch_current_app(app_bundle: Option<&Path>) -> Result<()> {
    let script = if let Some(bundle) = app_bundle.filter(|p| p.exists()) {
        format!(
            "sleep 0.65 && /usr/bin/open -n '{}'",
            bundle.to_string_lossy().replace('\'', "'\\''")
        )
    } else {
        let exe = std::env::current_exe()
            .map_err(|e| Error::Relaunch(format!("locate current_exe: {e}")))?;
        format!(
            "sleep 0.65 && '{}' &",
            exe.to_string_lossy().replace('\'', "'\\''")
        )
    };

    std::process::Command::new("/bin/sh")
        .args(["-c", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| Error::Relaunch(format!("spawn relaunch helper: {e}")))?;
    Ok(())
}

/// Cached explain session state for one canonical problem ID.
#[derive(Clone, Debug)]
pub struct ExplainSession {
    pub canonical_id: String,
    pub subject: CalloutSubject,
    pub loading: bool,
    pub started_at_ms: u64,
    pub diagnosis: Option<Diagnosis>,
    pub error: Option<String>,
    pub history: Vec<(String, String)>,
}

/// Summary of a background explain or self-repair task for floating status pills.
#[derive(Clone, Debug)]
pub struct BackgroundTaskSummary {
    pub canonical_id: String,
    pub subject: CalloutSubject,
    pub label: String,
    pub is_running: bool,
    pub is_repair: bool,
    pub is_error: bool,
    pub started_at_ms: u64,
}

#[derive(Default)]
struct RuntimeStore {
    explains: BTreeMap<String, ExplainSession>,
    repairs: BTreeMap<String, RepairProgress>,
}

/// Thread-safe coordinator managing canonical deduplication, background deliberations, and
/// guarded self-repair lifecycles for an application.
#[derive(Clone)]
pub struct WingwalkRuntime {
    tokio_rt: Arc<tokio::runtime::Runtime>,
    backend: Arc<dyn CouncilBackend>,
    canonicalizer: Arc<dyn ProblemCanonicalizer>,
    policy: RepairPolicy,
    store: Arc<RwLock<RuntimeStore>>,
}

impl WingwalkRuntime {
    /// Builds a new runtime with the given [`CouncilBackend`] and [`RepairPolicy`].
    pub fn new(backend: Arc<dyn CouncilBackend>, policy: RepairPolicy) -> Result<Self> {
        let tokio_rt = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .enable_all()
                .build()?,
        );
        Ok(Self {
            tokio_rt,
            backend,
            canonicalizer: Arc::new(DefaultCanonicalizer),
            policy,
            store: Arc::new(RwLock::new(RuntimeStore::default())),
        })
    }

    /// Attaches a custom [`ProblemCanonicalizer`] so multiple UI alerts map to one shared session.
    #[must_use]
    pub fn with_canonicalizer(mut self, canonicalizer: Arc<dyn ProblemCanonicalizer>) -> Self {
        self.canonicalizer = canonicalizer;
        self
    }

    /// Canonicalizes `subject` using the configured [`ProblemCanonicalizer`].
    #[must_use]
    pub fn canonicalize(&self, subject: CalloutSubject) -> CalloutSubject {
        self.canonicalizer.canonicalize(subject)
    }

    /// Lists seats currently available on the configured backend.
    #[must_use]
    pub fn available_seats(&self) -> Vec<crate::council::SeatSpec> {
        self.backend.available_seats()
    }

    /// Returns a cloned snapshot of an existing explain session, if present.
    #[must_use]
    pub fn explain_session(&self, canonical_id: &str) -> Option<ExplainSession> {
        self.store
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .explains
            .get(canonical_id)
            .cloned()
    }

    /// Returns a cloned snapshot of a repair job's progress, if present.
    #[must_use]
    pub fn repair_progress(&self, canonical_id: &str) -> Option<RepairProgress> {
        self.store
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .repairs
            .get(canonical_id)
            .cloned()
    }

    /// Inserts or updates a pre-built explain session (useful for rendering deterministic docs/tests).
    pub fn seed_explain_session(&self, session: ExplainSession) {
        self.store
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .explains
            .insert(session.canonical_id.clone(), session);
    }

    /// Inserts or updates a pre-built repair progress record (useful for deterministic docs/tests).
    pub fn seed_repair_progress(&self, canonical_id: impl Into<String>, progress: RepairProgress) {
        self.store
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .repairs
            .insert(canonical_id.into(), progress);
    }

    /// Returns active and completed background task summaries across all canonical problems.
    #[must_use]
    pub fn background_tasks(&self) -> Vec<BackgroundTaskSummary> {
        let guard = self.store.read().unwrap_or_else(|e| e.into_inner());
        let mut items = Vec::new();
        for (id, exp) in &guard.explains {
            if let Some(rep) = guard.repairs.get(id)
                && rep.phase != RepairPhase::Idle
            {
                items.push(BackgroundTaskSummary {
                    canonical_id: id.clone(),
                    subject: exp.subject.clone(),
                    label: rep.status_line.clone(),
                    is_running: rep.phase.is_active(),
                    is_repair: true,
                    is_error: rep.phase == RepairPhase::Failed,
                    started_at_ms: rep.started_at_ms,
                });
                continue;
            }
            if exp.loading || exp.error.is_some() {
                items.push(BackgroundTaskSummary {
                    canonical_id: id.clone(),
                    subject: exp.subject.clone(),
                    label: if exp.loading {
                        format!("Analyzing {}…", exp.subject.title)
                    } else {
                        format!("Explain error: {}", exp.subject.title)
                    },
                    is_running: exp.loading,
                    is_repair: false,
                    is_error: exp.error.is_some(),
                    started_at_ms: exp.started_at_ms,
                });
            }
        }
        items
    }

    /// Triggers an asynchronous explanation request for `subject` (canonicalized & deduplicated).
    ///
    /// Returns the canonical `element_id`. If an explanation for that canonical ID is already
    /// in flight, this is a no-op unless `force_refresh` is true.
    pub fn request_explain(
        &self,
        subject: CalloutSubject,
        routing: RoutingMode,
        user_prompt: Option<String>,
        app_context: Value,
        force_refresh: bool,
    ) -> String {
        let canon = self.canonicalize(subject);
        let id = canon.element_id.clone();

        let (prior_turns, exclude_seat_id) = {
            let mut guard = self.store.write().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = guard.explains.get(&id) {
                if existing.loading {
                    return id;
                }
                if existing.diagnosis.is_some() && !force_refresh && user_prompt.is_none() {
                    return id;
                }
            }
            let prev = guard.explains.get(&id).cloned();
            let mut history = prev.as_ref().map(|e| e.history.clone()).unwrap_or_default();
            if let Some(ref q) = user_prompt {
                history.push(("user".into(), q.clone()));
            }
            let exclude = prev
                .as_ref()
                .and_then(|e| e.diagnosis.as_ref())
                .and_then(|d| d.seat_notes.first())
                .map(|s| s.seat_id.clone());

            guard.explains.insert(
                id.clone(),
                ExplainSession {
                    canonical_id: id.clone(),
                    subject: canon.clone(),
                    loading: true,
                    started_at_ms: now_ms(),
                    diagnosis: prev.and_then(|e| e.diagnosis),
                    error: None,
                    history: history.clone(),
                },
            );
            (history, exclude)
        };

        let backend = Arc::clone(&self.backend);
        let store = Arc::clone(&self.store);
        let id_clone = id.clone();

        self.tokio_rt.spawn(async move {
            let req = ExplainRequest {
                subject: canon,
                routing,
                user_prompt,
                prior_turns,
                app_context,
                exclude_seat_id,
            };
            let res = backend.explain(req).await;
            let mut guard = store.write().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = guard.explains.get_mut(&id_clone) {
                entry.loading = false;
                match res {
                    Ok(diag) => {
                        entry
                            .history
                            .push(("assistant".into(), diag.headline.clone()));
                        entry.diagnosis = Some(diag);
                        entry.error = None;
                    }
                    Err(e) => {
                        entry.error = Some(e.to_string());
                    }
                }
            }
        });

        id
    }

    /// Starts the guarded multi-stage self-repair pipeline for `subject` + `diagnosis`.
    pub fn request_repair(
        &self,
        subject: CalloutSubject,
        diagnosis: Diagnosis,
        routing: RoutingMode,
        user_notes: Option<String>,
    ) -> String {
        let canon = self.canonicalize(subject);
        let id = canon.element_id.clone();

        {
            let mut guard = self.store.write().unwrap_or_else(|e| e.into_inner());
            if let Some(rep) = guard.repairs.get(&id)
                && rep.phase.is_active()
            {
                return id;
            }
            guard.repairs.insert(
                id.clone(),
                RepairProgress {
                    phase: RepairPhase::DeliberatingFixPlan,
                    status_line: "Step 1/4 · Preparing guarded self-repair…".into(),
                    models_used: diagnosis.models_used.clone(),
                    started_at_ms: now_ms(),
                    ..Default::default()
                },
            );
        }

        let backend = Arc::clone(&self.backend);
        let policy = self.policy.clone();
        let store = Arc::clone(&self.store);
        let id_clone = id.clone();

        self.tokio_rt.spawn(async move {
            run_repair_pipeline(
                id_clone, canon, diagnosis, routing, user_notes, backend, policy, store,
            )
            .await;
        });

        id
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_repair_pipeline(
    canonical_id: String,
    subject: CalloutSubject,
    diagnosis: Diagnosis,
    routing: RoutingMode,
    user_notes: Option<String>,
    backend: Arc<dyn CouncilBackend>,
    policy: RepairPolicy,
    store: Arc<RwLock<RuntimeStore>>,
) {
    let update = |f: &dyn Fn(&mut RepairProgress)| {
        let mut guard = store.write().unwrap_or_else(|e| e.into_inner());
        if let Some(rep) = guard.repairs.get_mut(&canonical_id) {
            f(rep);
        }
    };

    if !policy.workspace_root.is_dir() {
        update(&|r| {
            r.phase = RepairPhase::Failed;
            r.error = Some(
                Error::WorkspaceNotFound(policy.workspace_root.display().to_string()).to_string(),
            );
        });
        return;
    }

    update(&|r| {
        r.phase = RepairPhase::PatchingSource;
        r.status_line = "Step 2/4 · Applying minimal Rust source patch…".into();
    });

    let before_mtimes = snapshot_file_mtimes(&policy.workspace_root);
    let patch_res = backend
        .apply_patch(PatchRequest {
            workspace_root: policy.workspace_root.clone(),
            subject,
            diagnosis,
            routing,
            user_notes,
        })
        .await;

    let outcome = match patch_res {
        Ok(o) => o,
        Err(e) => {
            update(&|r| {
                r.phase = RepairPhase::Failed;
                r.error = Some(e.to_string());
            });
            return;
        }
    };

    let after_mtimes = snapshot_file_mtimes(&policy.workspace_root);
    let mut touched = diff_modified_files(&before_mtimes, &after_mtimes);
    for f in &outcome.files_modified {
        if !f.trim().is_empty() && !touched.contains(f) {
            touched.push(f.clone());
        }
    }

    if let Err(e) = enforce_extension_policy(
        &policy.workspace_root,
        &before_mtimes,
        &touched,
        &policy.allowed_extensions,
    ) {
        update(&|r| {
            r.phase = RepairPhase::Failed;
            r.files_modified = touched.clone();
            r.error = Some(e.to_string());
        });
        return;
    }

    if policy.execute_cargo && policy.verify_tests {
        update(&|r| {
            r.phase = RepairPhase::TestingAndBuilding;
            r.files_modified = touched.clone();
            r.status_line = "Step 3/4 · Running `cargo test` verification gate…".into();
        });
        if let Err(e) = run_cargo(&policy.workspace_root, &policy.test_args).await {
            update(&|r| {
                r.phase = RepairPhase::Failed;
                r.error = Some(e.to_string());
            });
            return;
        }
    }

    if policy.execute_cargo && policy.build_release {
        update(&|r| {
            r.phase = RepairPhase::TestingAndBuilding;
            r.files_modified = touched.clone();
            r.status_line = "Step 3/4 · Compiling `--release` binary…".into();
        });
        if let Err(e) = run_cargo(&policy.workspace_root, &policy.build_args).await {
            update(&|r| {
                r.phase = RepairPhase::Failed;
                r.error = Some(e.to_string());
            });
            return;
        }
    }

    if let Some(ref bundle) = policy.macos_bundle
        && policy.execute_cargo
    {
        update(&|r| {
            r.phase = RepairPhase::SigningAndInstalling;
            r.status_line = "Step 4/4 · Installing (`rm -f` + `cp`) & codesigning bundle…".into();
        });
        if let Err(e) = install_and_codesign_binary(
            &bundle.built_binary,
            &bundle.bundle_binary,
            &bundle.app_bundle,
        ) {
            update(&|r| {
                r.phase = RepairPhase::Failed;
                r.error = Some(e.to_string());
            });
            return;
        }
    }

    let will_relaunch = policy.auto_relaunch && outcome.requires_relaunch;
    update(&|r| {
        r.phase = if will_relaunch {
            RepairPhase::Relaunching
        } else {
            RepairPhase::Completed
        };
        r.summary = Some(outcome.summary.clone());
        r.files_modified = touched.clone();
        r.verification_note =
            (!outcome.verification_note.is_empty()).then(|| outcome.verification_note.clone());
        r.relaunch_scheduled = will_relaunch;
        r.status_line = if will_relaunch {
            "Verified & signed — relaunching mid-flight…".into()
        } else {
            "Repair complete & verified.".into()
        };
    });

    if will_relaunch {
        tokio::time::sleep(Duration::from_millis(900)).await;
        let bundle_path = policy.macos_bundle.as_ref().map(|b| b.app_bundle.as_path());
        if relaunch_current_app(bundle_path).is_ok() {
            std::process::exit(0);
        }
    }
}

async fn run_cargo(workspace_root: &Path, args: &[String]) -> Result<()> {
    let cargo = PathBuf::from("cargo");
    let mut cmd = scrubbed_command(&cargo, workspace_root);
    cmd.args(args);
    let (code, _, stderr) = run_command_captured(cmd, None, Duration::from_secs(300)).await?;
    if code == 0 {
        Ok(())
    } else {
        Err(Error::CommandFailed {
            cmd: format!("cargo {}", args.join(" ")),
            code,
            stderr: sanitize_text(&stderr, 600),
        })
    }
}

/// Current UNIX epoch timestamp in milliseconds.
#[must_use]
pub fn now_ms() -> u64 {
    Utc::now().timestamp_millis().max(0) as u64
}
