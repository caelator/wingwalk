#![forbid(unsafe_code)]

use std::path::PathBuf;
use wingwalk::WingwalkConfig;

fn arg_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn main() {
    // Strip macOS LaunchServices `-psn_*` process serial number flags when launched from Finder/Dock.
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| !a.starts_with("-psn_"))
        .collect();

    if let Some(icon_out) = arg_value(&args, "--export-icon") {
        let rgba = wingwalk::studio::render_app_icon_rgba(1024);
        if let Err(e) = image::save_buffer(
            &icon_out,
            &rgba,
            1024,
            1024,
            image::ColorType::Rgba8,
        ) {
            eprintln!("wingwalk-app error: failed to export icon to {icon_out}: {e}");
            std::process::exit(1);
        }
        return;
    }

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("wingwalk-app error: failed to initialize async runtime: {e}");
            std::process::exit(1);
        }
    };
    let _enter = rt.enter();

    let (cfg, cfg_path) = if let Some(explicit) = arg_value(&args, "--config") {
        let path = PathBuf::from(explicit);
        match WingwalkConfig::load_trusted(&path) {
            Ok(c) => (c, path),
            Err(e) => {
                eprintln!("wingwalk-app error: {e}");
                std::process::exit(1);
            }
        }
    } else {
        wingwalk::studio::load_standalone_studio_config()
    };

    let force_sim = args.iter().any(|a| a == "--sim");
    if let Err(e) = wingwalk::studio::run_studio(cfg, Some(cfg_path), force_sim, rt.handle().clone())
    {
        eprintln!("wingwalk-app error: {e}");
        std::process::exit(1);
    }
}
