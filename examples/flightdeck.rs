#[path = "shared/mod.rs"]
mod shared;

use std::sync::Arc;
use wingwalk::ui::CalloutUiState;
use wingwalk::{
    CliCouncilBackend, CouncilBackend, RepairPolicy, SimulatedBackend, WingwalkRuntime,
};

struct FlightDeckApp {
    runtime: WingwalkRuntime,
    ui_state: CalloutUiState,
    dark: bool,
    themed: bool,
    mode_badge: String,
}

impl eframe::App for FlightDeckApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if !self.themed {
            shared::install_theme(ctx, self.dark);
            self.themed = true;
        }
        shared::draw_flightdeck_frame(
            ctx,
            &self.runtime,
            &mut self.ui_state,
            &mut self.dark,
            &self.mode_badge,
        );
    }
}

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let force_live = args.iter().any(|a| a == "--live");
    let force_sim = args.iter().any(|a| a == "--sim");

    let live_backend = CliCouncilBackend::detect();
    let use_live = force_live || (!force_sim && !live_backend.available_seats().is_empty());

    let (backend, mode_badge): (Arc<dyn CouncilBackend>, String) = if use_live {
        let label = format!("LIVE · {}", live_backend.discovery().summary_label());
        (Arc::new(live_backend), label)
    } else {
        (
            Arc::new(SimulatedBackend::default()),
            "SIMULATED DEMO".to_owned(),
        )
    };

    let policy = if use_live {
        RepairPolicy::new(std::env::current_dir().unwrap_or_else(|_| ".".into()))
    } else {
        RepairPolicy::dry_run(std::env::current_dir().unwrap_or_else(|_| ".".into()))
    };

    let runtime = WingwalkRuntime::new(backend, policy)
        .expect("tokio runtime init")
        .with_canonicalizer(Arc::new(shared::flightdeck_canonicalizer()));

    let ui_state = CalloutUiState {
        show_launcher_bubble: true,
        ..Default::default()
    };

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([1280.0, 800.0]),
        ..Default::default()
    };

    eframe::run_native(
        "FlightDeck Telemetry · Wingwalk Demo",
        options,
        Box::new(move |_cc| {
            Ok(Box::new(FlightDeckApp {
                runtime,
                ui_state,
                dark: true,
                themed: false,
                mode_badge,
            }))
        }),
    )
}
