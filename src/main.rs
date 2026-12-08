mod app;
// BEAM02 primitives (Phase 1). Production still speaks BEAM01; these are wired in at the cutover.
#[allow(dead_code)]
mod auth;
mod crypto;
mod discovery;
#[allow(dead_code)]
mod identity;
mod net;
mod store;

fn main() -> eframe::Result {
    // One device is one profile. `--profile NAME` (or BEAM_PROFILE) runs a separate
    // profile with its own identity, history and keys, e.g. to test on one machine.
    let args: Vec<String> = std::env::args().collect();
    let profile = args
        .iter()
        .position(|a| a == "--profile")
        .and_then(|i| args.get(i + 1).cloned())
        .or_else(|| std::env::var("BEAM_PROFILE").ok())
        .filter(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'))
        .unwrap_or_else(|| "default".into());

    let (profile, state, warning) = match store::Profile::open(&profile) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("beam: cannot open profile \"{profile}\": {e}");
            std::process::exit(1);
        }
    };
    let title = if profile.name == "default" { "Beam".to_string() } else { format!("Beam ({})", profile.name) };
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title(&title)
            .with_inner_size([960.0, 640.0])
            .with_min_inner_size([680.0, 420.0]),
        ..Default::default()
    };
    eframe::run_native(&title, options, Box::new(|cc| Ok(Box::new(app::BeamApp::new(cc, profile, state, warning)))))
}
