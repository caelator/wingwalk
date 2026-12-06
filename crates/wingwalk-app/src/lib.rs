#![forbid(unsafe_code)]

//! Thin launcher bootstrap for `wingwalk-app` (`L4`).
//!
//! Architectural invariants:
//! - Owns a SINGLE multi-threaded [`tokio::runtime::Runtime`].
//! - **NEVER calls `rt.enter()` on the main GUI thread** (preventing Tokio nested-runtime panics).
//! - Runs lossless v1 -> v2 config migration check and startup orphan GC (`gc_orphaned_worktrees_and_backups`)
//!   before passing `rt.handle().clone()` into [`StudioActorHandle::spawn`].

use std::path::PathBuf;
use std::sync::Arc;
use thiserror::Error;
use wingwalk_core::migrate::{MigrationReport, migrate_v1_config_dir};
use wingwalk_core::{Clock, SystemClock};
use wingwalk_repair::{
    DEFAULT_BACKUP_TTL_MS, GcReport, SystemProcessLiveness, gc_orphaned_worktrees_and_backups,
};
use wingwalk_studio::{ProjectProfile, StudioActor, StudioActorHandle};

#[derive(Debug, Error)]
pub enum LauncherError {
    #[error("core error: {0}")]
    Core(#[from] wingwalk_core::CoreError),

    #[error("repair error: {0}")]
    Repair(#[from] wingwalk_repair::RepairError),

    #[error("studio error: {0}")]
    Studio(#[from] wingwalk_studio::StudioError),

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, LauncherError>;

/// Configuration for booting the thin `wingwalk-app` launcher.
#[derive(Clone, Debug)]
pub struct AppLauncherConfig {
    pub workspace_root: PathBuf,
    pub config_dir: PathBuf,
    pub journal_dir: PathBuf,
    pub profile_name: String,
    pub backup_ttl_ms: u64,
}

impl AppLauncherConfig {
    /// Builds default launcher paths rooted under the current user's config directory.
    #[must_use]
    pub fn from_workspace(workspace_root: impl Into<PathBuf>) -> Self {
        let ws = workspace_root.into();
        let cfg_dir = wingwalk_sandbox::home_dir()
            .map(|h| h.join(".config").join("wingwalk"))
            .unwrap_or_else(|| ws.join(".wingwalk"));
        let journal_dir = cfg_dir.join("journal");
        let name = ws
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("Workspace")
            .to_owned();
        Self {
            workspace_root: ws,
            config_dir: cfg_dir,
            journal_dir,
            profile_name: name,
            backup_ttl_ms: DEFAULT_BACKUP_TTL_MS,
        }
    }
}

/// Active bootstrapped launcher state holding the single Tokio runtime and [`StudioActorHandle`].
pub struct BootstrappedApp {
    pub runtime: tokio::runtime::Runtime,
    pub studio: StudioActorHandle,
    pub migration: Option<MigrationReport>,
    pub gc_report: GcReport,
}

/// Runs startup v1->v2 migration check + orphan GC, creates a single multi-thread Tokio
/// runtime **without** calling `rt.enter()` on the calling thread, and spawns [`StudioActor`]
/// using `rt.handle().clone()`.
pub fn bootstrap_app(cfg: &AppLauncherConfig, clock: Arc<dyn Clock>) -> Result<BootstrappedApp> {
    // 1. Lossless v1 -> v2 config migration check if config_dir exists.
    let migration = if cfg.config_dir.is_dir() {
        Some(migrate_v1_config_dir(&cfg.config_dir)?)
    } else {
        None
    };

    // 2. Startup orphan-worktree and expired-backup GC.
    let gc_report = gc_orphaned_worktrees_and_backups(
        &cfg.workspace_root,
        &cfg.journal_dir,
        cfg.backup_ttl_ms,
        clock.as_ref(),
        &SystemProcessLiveness,
    )?;

    // 3. Single multi-threaded Tokio runtime — NEVER call `rt.enter()` on the main thread!
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?;

    let profile = ProjectProfile::local(
        "default",
        &cfg.profile_name,
        &cfg.workspace_root,
        &cfg.journal_dir,
    );
    let actor = StudioActor::new(profile, clock)?;
    let rt_handle = runtime.handle().clone();
    let studio = StudioActorHandle::spawn(actor, &rt_handle);

    Ok(BootstrappedApp {
        runtime,
        studio,
        migration,
        gc_report,
    })
}

/// Convenience production bootstrap using [`SystemClock`].
pub fn bootstrap_default(workspace_root: impl Into<PathBuf>) -> Result<BootstrappedApp> {
    let cfg = AppLauncherConfig::from_workspace(workspace_root);
    bootstrap_app(&cfg, Arc::new(SystemClock))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use wingwalk_core::clock::MockClock;
    use wingwalk_core::crypto::random_hex;

    #[test]
    fn launcher_owns_single_runtime_never_enters_main_thread_and_runs_migration_and_gc() {
        let root = std::env::temp_dir().join(format!("ww-app-boot-{}", random_hex(8)));
        let ws = root.join("workspace");
        let cfg_dir = root.join("config");
        let journal_dir = root.join("journal");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::write(
            cfg_dir.join("wingwalk.toml"),
            "[wingwalk]\nworkspace = \".\"\n",
        )
        .unwrap();

        let cfg = AppLauncherConfig {
            workspace_root: ws,
            config_dir: cfg_dir.clone(),
            journal_dir,
            profile_name: "BootTest".into(),
            backup_ttl_ms: DEFAULT_BACKUP_TTL_MS,
        };
        let clock = Arc::new(MockClock::new(1_767_225_600_000));
        let app = bootstrap_app(&cfg, clock).unwrap();

        // CRITICAL INVARIANT: Main thread MUST NOT have entered the Tokio runtime!
        assert!(
            tokio::runtime::Handle::try_current().is_err(),
            "wingwalk-app MUST NOT call rt.enter() on the main GUI thread"
        );

        // Migration ran losslessly on the v1 config directory.
        let mig = app.migration.as_ref().expect("migration report");
        assert_eq!(mig.migrated_files.len(), 1);

        // StudioActor is live on the background runtime and readable lock-free on the main thread!
        let snap = app.studio.snapshot_latest();
        assert_eq!(snap.active_profile_name, "BootTest");

        let _ = fs::remove_dir_all(&root);
    }
}
