#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;
use wingwalk_app::bootstrap_default;

fn main() -> ExitCode {
    let workspace = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

    match bootstrap_default(&workspace) {
        Ok(app) => {
            let snap = app.studio.snapshot_latest();
            println!(
                "wingwalk-app bootstrapped (profile={}, gc_pruned_worktrees={}, gc_pruned_backups={})",
                snap.active_profile_name,
                app.gc_report.pruned_worktrees.len(),
                app.gc_report.pruned_backups.len()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("wingwalk-app failed to boot: {e}");
            ExitCode::FAILURE
        }
    }
}
